package store

import (
	"database/sql"
	"encoding/json"
	"path/filepath"
	"testing"

	"github.com/Lutfifakee-Project/gseer/internal/packloader"
	"github.com/Lutfifakee-Project/gseer/internal/testsupport"
)

// buildLevel1DB creates a genuine migration-level-1 database (schema 001
// only, no source_class column) by applying migration 001 through raw SQL —
// the V1→V2 upgrade target for the drill.
func buildLevel1DB(t *testing.T, path string, packDir string) {
	t.Helper()
	db, err := sql.Open("sqlite", "file:"+path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec(`CREATE TABLE migrations (
		version INTEGER PRIMARY KEY,
		applied_at TEXT NOT NULL)`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(migrations[0]); err != nil {
		t.Fatalf("apply migration 001: %v", err)
	}
	if _, err := db.Exec(`INSERT INTO migrations(version, applied_at) VALUES (1, '2026-12-01T00:00:00Z')`); err != nil {
		t.Fatal(err)
	}
	// seed rows from the v1 fixture pack (simulating a pre-Phase-1 ingest)
	p, err := packloader.Open(packDir)
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	err = packloader.StreamObservations(p.Dir, func(o *packloader.Observation) error {
		_, err := db.Exec(`INSERT OR IGNORE INTO observations
			(asset_id, observed_at, source_name, source_kind, source_url, source_ref, source_license, attrs, country)
			VALUES (?,?,?,?,?,?,?,?,?)`,
			o.AssetID, o.ObservedAt, o.Source.Name, o.Source.Kind, o.Source.URL,
			o.Source.Ref, o.Source.License, "{}", "")
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
}

func countRows(t *testing.T, db *DB, q string) int {
	t.Helper()
	var n int
	if err := db.QueryRow(q).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func metaVal(t *testing.T, db *DB, key string) string {
	t.Helper()
	var v string
	_ = db.QueryRow(`SELECT v FROM meta WHERE k=?`, key).Scan(&v)
	return v
}

// TestUpgradeV1ToV2WithBackfill pins mandate §6 items 1–3: a genuine level-1
// database upgrades to level 2 on open; historical rows are consistent
// (never rewritten — source_class stays NULL for pre-migration rows, read-
// time derivation covers them); no data is lost.
func TestUpgradeV1ToV2WithBackfill(t *testing.T) {
	dir := t.TempDir()
	packDir, err := testsupport.WriteFixturePack(filepath.Join(dir, "pack"), "1.0.0", "snap-a", []testsupport.Spec{
		{Type: "ip", Value: "192.0.2.1"},
		{Type: "domain", Value: "example.com"},
		{Type: "service", Value: "https", Attrs: map[string]any{"protocol": "tcp", "port": 443}},
	})
	if err != nil {
		t.Fatal(err)
	}
	dbPath := filepath.Join(dir, "gseer.db")
	buildLevel1DB(t, dbPath, packDir)

	db, err := Open(dbPath)
	if err != nil {
		t.Fatalf("upgrade open failed: %v", err)
	}
	defer db.Close()
	cur, _ := db.MigrationsCurrent()
	if !cur {
		t.Fatal("upgraded DB must report migrations current")
	}
	var lvl int
	if err := db.QueryRow(`SELECT COALESCE(MAX(version),0) FROM migrations`).Scan(&lvl); err != nil || lvl != SchemaVersion {
		t.Fatalf("migration level %d != %d (err %v)", lvl, SchemaVersion, err)
	}
	// historical rows consistent: count preserved, schema untouched
	if n := countRows(t, db, `SELECT COUNT(*) FROM observations`); n != 3 {
		t.Fatalf("historical observations lost: %d != 3", n)
	}
	// pre-migration rows carry NULL source_class (never backfilled into
	// already-ingested rows — read-time derivation covers them)
	var nullN int
	if err := db.QueryRow(`SELECT COUNT(*) FROM observations WHERE source_class IS NULL`).Scan(&nullN); err != nil || nullN != 3 {
		t.Fatalf("pre-migration rows must keep NULL source_class: %d != 3 (err %v)", nullN, err)
	}
}

// TestIngestBackfillsSourceClass pins mandate §6 item 2: pack-apply-time
// backfill — v1 pack records derive class from the kind map; v2 pack records
// carry their explicit class; fixture rows stay NULL; pre-existing rows are
// never rewritten.
func TestIngestBackfillsSourceClass(t *testing.T) {
	db, err := Open(filepath.Join(t.TempDir(), "gseer.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	// v1 fixture pack: kind=fixture rows → NULL
	v1pack, err := testsupport.WriteFixturePack(filepath.Join(t.TempDir(), "p1"), "1.0.0", "snap-v1", []testsupport.Spec{
		{Type: "ip", Value: "192.0.2.1"},
	})
	if err != nil {
		t.Fatal(err)
	}
	_ = ingest(t, db, v1pack)
	var nullN int
	if err := db.QueryRow(`SELECT COUNT(*) FROM observations WHERE source_class IS NULL`).Scan(&nullN); err != nil || nullN != 1 {
		t.Fatalf("fixture rows must stay NULL: %d != 1 (err %v)", nullN, err)
	}

	// v1-shaped real-kind rows derive class from the kind map
	v1b, err := testsupport.WriteFixturePack(filepath.Join(t.TempDir(), "p1b"), "1.0.0", "snap-v1b", []testsupport.Spec{
		{Type: "ip", Value: "192.0.2.5", Kind: "registry"},
		{Type: "ip", Value: "192.0.2.6", Kind: "dns"},
	})
	if err != nil {
		t.Fatal(err)
	}
	_ = ingest(t, db, v1b)
	var prN, poN int
	if err := db.QueryRow(`SELECT COUNT(*) FROM observations WHERE source_class='P-R'`).Scan(&prN); err != nil || prN != 1 {
		t.Fatalf("registry row must backfill P-R: %d != 1 (err %v)", prN, err)
	}
	if err := db.QueryRow(`SELECT COUNT(*) FROM observations WHERE source_class='P-O'`).Scan(&poN); err != nil || poN != 1 {
		t.Fatalf("dns row must backfill P-O: %d != 1 (err %v)", poN, err)
	}
	// fixture rows still NULL after the second ingest
	if err := db.QueryRow(`SELECT COUNT(*) FROM observations WHERE source_class IS NULL`).Scan(&nullN); err != nil || nullN != 1 {
		t.Fatalf("fixture rows must remain NULL: %d != 1", nullN)
	}
	// meta: v1 pack → schema.record unchanged vs baseline, pack_schema v1
	if got := metaVal(t, db, "schema.record"); got != packloader.RecordIDV1 {
		t.Fatalf("schema.record %q != %q", got, packloader.RecordIDV1)
	}
	if got := metaVal(t, db, "dataset.pack_schema"); got != packloader.SchemaID {
		t.Fatalf("pack_schema %q != v1", got)
	}

	// v2 pack: explicit classes + producer meta
	v2pack, err := testsupport.WriteFixturePackV2(filepath.Join(t.TempDir(), "p2"), "2.0.0", "snap-v2", "6265ac770270cfd2262423554c39a685b432e8dd", []testsupport.Spec{
		{Type: "domain", Value: "example.net", Kind: "probe", Class: "A", ConsentRef: "owner-authz-record-1", BudgetID: "b-1"},
	})
	if err != nil {
		t.Fatal(err)
	}
	_ = ingest(t, db, v2pack)
	var aN int
	if err := db.QueryRow(`SELECT COUNT(*) FROM observations WHERE source_class='A'`).Scan(&aN); err != nil || aN != 1 {
		t.Fatalf("v2 class A row must keep explicit class: %d != 1 (err %v)", aN, err)
	}
	if got := metaVal(t, db, "schema.record"); got != packloader.RecordIDV2 {
		t.Fatalf("schema.record after v2 ingest %q != %q", got, packloader.RecordIDV2)
	}
	if got := metaVal(t, db, "dataset.pack_schema"); got != packloader.SchemaIDV2 {
		t.Fatalf("pack_schema after v2 ingest %q != v2", got)
	}
	if got := metaVal(t, db, "dataset.producer_commit"); got != "6265ac770270cfd2262423554c39a685b432e8dd" {
		t.Fatalf("producer_commit %q not recorded", got)
	}
	var byClass map[string]int
	if err := json.Unmarshal([]byte(metaVal(t, db, "dataset.by_class")), &byClass); err != nil || byClass["A"] != 1 {
		t.Fatalf("by_class meta wrong: %v (err %v)", byClass, err)
	}
}

// TestMigrationReapplyAfterDowngradeDrill pins mandate §6 items 4–8: a real
// downgrade (migration row + column removed) followed by re-apply succeeds;
// repeated upgrade is a no-op; a failing migration rolls back atomically and
// loses no data.
func TestMigrationReapplyAfterDowngradeDrill(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "gseer.db")
	db, err := Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	seed := filepath.Join(dir, "pack")
	p, err := testsupport.WriteFixturePack(seed, "1.0.0", "snap-drill", []testsupport.Spec{
		{Type: "ip", Value: "192.0.2.9"},
	})
	if err != nil {
		t.Fatal(err)
	}
	_ = ingest(t, db, p)
	if n := countRows(t, db, `SELECT COUNT(*) FROM observations`); n != 1 {
		t.Fatalf("seed wrong: %d", n)
	}
	db.Close()

	// (4) rollback: genuine downgrade — drop migration row 2 AND the column
	down, err := sql.Open("sqlite", "file:"+dbPath+"?_pragma=busy_timeout(5000)")
	if err != nil {
		t.Fatal(err)
	}
	// down-drill the NEWEST migration (whatever SchemaVersion currently is):
	// delete its version row and reverse its schema change, so reapply must
	// re-run it cleanly (the drill tracks the current migration level;
	// B-P7: the newest migration is now 004 — the fingerprint expression
	// indexes — so the drill reverses THOSE)
	if _, err := down.Exec(`DELETE FROM migrations WHERE version=?`, SchemaVersion); err != nil {
		t.Fatal(err)
	}
	for _, idx := range []string{"idx_assets_attr_app", "idx_assets_attr_product", "idx_assets_attr_version"} {
		if _, err := down.Exec(`DROP INDEX IF EXISTS ` + idx); err != nil {
			t.Fatalf("downgrade drop %s: %v", idx, err)
		}
	}
	down.Close()

	// (5) reapply: reopen re-runs migration 002 cleanly, data survives
	db2, err := Open(dbPath)
	if err != nil {
		t.Fatalf("reapply after downgrade failed: %v", err)
	}
	cur, _ := db2.MigrationsCurrent()
	if !cur {
		t.Fatal("reapplied DB must be current")
	}
	if n := countRows(t, db2, `SELECT COUNT(*) FROM observations`); n != 1 {
		t.Fatalf("reapply lost data: %d != 1", n)
	}
	if n := countRows(t, db2, `SELECT COUNT(*) FROM assets`); n != 1 {
		t.Fatalf("reapply lost assets: %d != 1", n)
	}

	// (6) repeated upgrade: opening again must be a no-op
	db3, err := Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	var applied int
	if err := db3.QueryRow(`SELECT COUNT(*) FROM migrations`).Scan(&applied); err != nil || applied != SchemaVersion {
		t.Fatalf("repeated upgrade must not duplicate migration rows: %d != %d (err %v)", applied, SchemaVersion, err)
	}
	db3.Close()

	// (7) failing migration rolls back atomically: a broken migration entry
	// must leave no partial version row and no schema change
	orig := migrations
	migrations = append(migrations, `CREATE TABLE broken (`) // invalid SQL
	_, err = Open(filepath.Join(dir, "fresh.db"))
	migrations = orig
	if err == nil {
		t.Fatal("broken migration must fail the open")
	}
	chk, err := sql.Open("sqlite", "file:"+filepath.Join(dir, "fresh.db"))
	if err != nil {
		t.Fatal(err)
	}
	var badRows, allRows int
	_ = chk.QueryRow(`SELECT COUNT(*) FROM migrations WHERE version > ?`, SchemaVersion).Scan(&badRows)
	_ = chk.QueryRow(`SELECT COUNT(*) FROM migrations`).Scan(&allRows)
	chk.Close()
	if badRows != 0 || allRows != SchemaVersion {
		t.Fatalf("failed migration must not record a version row beyond %d (atomic rollback): bad=%d all=%d", SchemaVersion, badRows, allRows)
	}

	// (8) no data loss: the drilled database still holds the seeded history
	db4, err := Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer db4.Close()
	if n := countRows(t, db4, `SELECT COUNT(*) FROM observations`); n != 1 {
		t.Fatalf("drill lost observations: %d != 1", n)
	}
	if ic, err := db4.IntegrityCheck(); err != nil || ic != "ok" {
		t.Fatalf("integrity check after drill: %s (err %v)", ic, err)
	}
}
