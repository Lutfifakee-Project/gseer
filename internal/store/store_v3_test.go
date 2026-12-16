package store

import (
	"database/sql"
	"path/filepath"
	"testing"

	"github.com/Lutfifakee-Project/gseer/internal/packloader"
	"github.com/Lutfifakee-Project/gseer/internal/testsupport"
)

// TestMigration003Accelerators pins P2-1 migration 003: ip/cidr records
// carrying attrs.asn populate the rebuildable ip_asn / prefix_announce
// accelerators at ingest; migration 003 applies additively on open.
// TestMigration003UpgradeBackfill pins the F6 remediation (review
// 2026-12-08): migration 003 rebuilds the accelerators from existing
// observations on a v2→v3 upgrade — previously ingested asn data is not
// lost to empty accelerators.
func TestMigration003UpgradeBackfill(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "gseer.db")
	db, err := Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	db.Close()
	// simulate a v2 database: drop the 003 tables + forget migration 003
	// (raw sql handle: *DB exposes only read queries)
	raw, err := sql.Open("sqlite", "file:"+dbPath+"?_pragma=busy_timeout(5000)")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := raw.Exec(`DELETE FROM migrations WHERE version >= 3`); err != nil {
		t.Fatal(err)
	}
	if _, err := raw.Exec(`DROP TABLE ip_asn`); err != nil {
		t.Fatal(err)
	}
	if _, err := raw.Exec(`DROP TABLE prefix_announce`); err != nil {
		t.Fatal(err)
	}
	// B-P7: forget migration 004 as well (its indexes are rebuilt additively
	// when the runner re-applies 003 and 004)
	if _, err := raw.Exec(`DROP INDEX IF EXISTS idx_assets_attr_app`); err != nil {
		t.Fatal(err)
	}
	if _, err := raw.Exec(`DROP INDEX IF EXISTS idx_assets_attr_product`); err != nil {
		t.Fatal(err)
	}
	if _, err := raw.Exec(`DROP INDEX IF EXISTS idx_assets_attr_version`); err != nil {
		t.Fatal(err)
	}
	// seed a v2-era observation + its asset projection with an ASN attr
	if _, err := raw.Exec(`INSERT INTO observations(asset_id, observed_at, source_name, source_kind, source_ref, source_license, attrs)
		VALUES ('aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa', '2026-01-01T00:00:00Z', 'iptoasn', 'feed', 'r1', 'PDDL', '{"asn":"AS13335"}')`); err != nil {
		t.Fatal(err)
	}
	if _, err := raw.Exec(`INSERT INTO assets(asset_id, type, value, first_seen, last_seen, active, latest_attrs, sources)
		VALUES ('aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa', 'ip', '1.1.1.1', '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z', 1, '{"asn":"AS13335"}', '["iptoasn"]')`); err != nil {
		t.Fatal(err)
	}
	raw.Close()

	// reopen at v3: migration 003 re-applies and backfills the accelerators
	db2, err := Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer db2.Close()
	var n int
	if err := db2.QueryRow(`SELECT COUNT(*) FROM ip_asn WHERE asn=13335`).Scan(&n); err != nil || n != 1 {
		t.Fatalf("upgraded DB must backfill ip_asn from observations: %d != 1 (err %v)", n, err)
	}
	if cur, _ := db2.MigrationsCurrent(); !cur {
		t.Fatal("upgraded DB must be current")
	}
}

func TestMigration003Accelerators(t *testing.T) {
	db, err := Open(filepath.Join(t.TempDir(), "gseer.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var lvl int
	if err := db.QueryRow(`SELECT COALESCE(MAX(version),0) FROM migrations`).Scan(&lvl); err != nil || lvl != SchemaVersion {
		t.Fatalf("migration level %d != %d (err %v)", lvl, SchemaVersion, err)
	}

	packDir, err := testsupport.WriteFixturePackV2(filepath.Join(t.TempDir(), "pack"), "2.0.0", "snap-acc-1",
		"6265ac770270cfd2262423554c39a685b432e8dd", []testsupport.Spec{
			{Type: "ip", Value: "1.1.1.1", Attrs: map[string]any{"asn": "13335"}},
			{Type: "ip", Value: "8.8.8.8", Attrs: map[string]any{"asn": 15169}},
			{Type: "cidr", Value: "1.0.0.0/24", Attrs: map[string]any{"asn": "AS13335"}},
			{Type: "cidr", Value: "8.8.8.0/24", Attrs: map[string]any{"asn": "15169"}},
			{Type: "domain", Value: "example.com"}, // no asn → no accelerator rows
		})
	if err != nil {
		t.Fatal(err)
	}
	p, err := packloader.Open(packDir)
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	res, err := db.IngestStream(p)
	if err != nil {
		t.Fatal(err)
	}
	if res.IPASNRows != 2 || res.PrefixAnnounceRows != 2 {
		t.Fatalf("accelerator rows wrong: ip_asn=%d prefix_announce=%d (result %+v)", res.IPASNRows, res.PrefixAnnounceRows, res)
	}
	var n int
	if err := db.QueryRow(`SELECT COUNT(*) FROM ip_asn WHERE asn=13335`).Scan(&n); err != nil || n != 1 {
		t.Fatalf("ip_asn AS13335 rows %d != 1 (err %v)", n, err)
	}
	if err := db.QueryRow(`SELECT COUNT(*) FROM prefix_announce WHERE asn=13335`).Scan(&n); err != nil || n != 1 {
		t.Fatalf("prefix_announce AS13335 rows %d != 1 (err %v)", n, err)
	}
	// re-ingesting the same pack: accelerator upserts are idempotent
	if _, err := db.IngestStream(p); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRow(`SELECT COUNT(*) FROM ip_asn`).Scan(&n); err != nil || n != 2 {
		t.Fatalf("re-ingest must not duplicate accelerator rows: %d != 2 (err %v)", n, err)
	}
}
