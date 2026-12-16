package updater

import (
	"path/filepath"
	"testing"

	"github.com/Lutfifakee-Project/gseer/internal/config"
	"github.com/Lutfifakee-Project/gseer/internal/packloader"
	"github.com/Lutfifakee-Project/gseer/internal/store"
	"github.com/Lutfifakee-Project/gseer/internal/testsupport"
)

// v2PackDir builds a v2 fixture pack for the drill.
func v2PackDir(t *testing.T, snap string) string {
	t.Helper()
	return mustPackV2(t, snap, []testsupport.Spec{
		{Type: "ip", Value: "192.0.2.20", Kind: "registry", Class: "P-R"},
		{Type: "ip", Value: "192.0.2.21", Kind: "dns", Class: "P-O"},
		{Type: "domain", Value: "drill.example", Kind: "probe", Class: "A", ConsentRef: "owner-authz-record-1", BudgetID: "b-drill"},
	})
}

func mustPackV2(t *testing.T, snap string, specs []testsupport.Spec) string {
	t.Helper()
	p, err := testsupport.WriteFixturePackV2(filepath.Join(t.TempDir(), snap), "2.0.0", snap, "6265ac770270cfd2262423554c39a685b432e8dd", specs)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func mustPackV1(t *testing.T, snap string) string {
	t.Helper()
	p, err := testsupport.WriteFixturePack(filepath.Join(t.TempDir(), snap), "1.0.0", snap, []testsupport.Spec{
		{Type: "ip", Value: "192.0.2.30"},
		{Type: "domain", Value: "v1.example"},
	})
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// TestV2PackUpdateAndRollbackDrill (A-9) pins the full update/rollback/
// reapply cycle on a v2 pack: fresh update applies migration 002 + class
// backfill; a second update swaps atomically; rollback restores the previous
// dataset through the existing journal/recover path (no new rollback
// machinery); re-apply (update again) succeeds; search parity holds via
// snapshot ids and integrity checks.
func TestV2PackUpdateAndRollbackDrill(t *testing.T) {
	cfg := testConfig(t)

	// fresh update from a v2 pack
	res, err := Update(cfg, v2PackDir(t, "snap-drill-a"))
	if err != nil {
		t.Fatalf("v2 pack update must succeed: %v", err)
	}
	snapA := snapID(t, cfg.DBPath())
	if snapA != "snap-drill-a" || res == nil {
		t.Fatalf("snapshot id wrong: %q", snapA)
	}
	// migration level 2 + class backfill present after update
	dbv, err := openReadOnly(cfg.DBPath())
	if err != nil {
		t.Fatal(err)
	}
	var lvl, classN int
	_ = dbv.QueryRow(`SELECT COALESCE(MAX(version),0) FROM migrations`).Scan(&lvl)
	_ = dbv.QueryRow(`SELECT COUNT(*) FROM observations WHERE source_class='P-R'`).Scan(&classN)
	dbv.Close()
	if lvl != store.SchemaVersion {
		t.Fatalf("migration level after v2 update: %d != %d", lvl, store.SchemaVersion)
	}
	if classN != 1 {
		t.Fatalf("P-R backfill missing: %d != 1", classN)
	}

	// second update (v1 pack) — atomic swap, history retained
	if _, err := Update(cfg, mustPackV1(t, "snap-drill-b")); err != nil {
		t.Fatalf("second update (v1 pack) must succeed: %v", err)
	}
	if got := snapID(t, cfg.DBPath()); got != "snap-drill-b" {
		t.Fatalf("snapshot after second update: %q != snap-drill-b", got)
	}

	// rollback: restores snap-drill-a through the journal/recover path
	rb, err := Rollback(cfg)
	if err != nil {
		t.Fatalf("rollback must succeed: %v", err)
	}
	if rb == nil {
		t.Fatal("rollback result missing")
	}
	if got := snapID(t, cfg.DBPath()); got != "snap-drill-a" {
		t.Fatalf("rollback restored %q != snap-drill-a", got)
	}
	// integrity after rollback
	icv, err := openReadOnly(cfg.DBPath())
	if err != nil {
		t.Fatal(err)
	}
	var ic string
	_ = icv.QueryRow(`PRAGMA integrity_check`).Scan(&ic)
	icv.Close()
	if ic != "ok" {
		t.Fatalf("integrity after rollback: %s", ic)
	}

	// re-apply: update again (recovery of the forward state)
	if _, err := Update(cfg, mustPackV1(t, "snap-drill-c")); err != nil {
		t.Fatalf("re-apply after rollback must succeed: %v", err)
	}
	if got := snapID(t, cfg.DBPath()); got != "snap-drill-c" {
		t.Fatalf("re-apply snapshot: %q != snap-drill-c", got)
	}
}

// TestV1PackStillUpdates pins backward compatibility end to end: a v1 pack
// still updates cleanly (v2 tolerance is additive, never a regression).
func TestV1PackStillUpdates(t *testing.T) {
	cfg := testConfig(t)
	if _, err := Update(cfg, mustPackV1(t, "snap-v1-compat")); err != nil {
		t.Fatalf("v1 pack update must succeed: %v", err)
	}
	dbv, err := openReadOnly(cfg.DBPath())
	if err != nil {
		t.Fatal(err)
	}
	defer dbv.Close()
	var schema string
	_ = dbv.QueryRow(`SELECT v FROM meta WHERE k='dataset.pack_schema'`).Scan(&schema)
	if schema != packloader.SchemaID {
		t.Fatalf("v1 pack must record pack_schema v1, got %q", schema)
	}
}

var _ = config.Config{} // keep import stable if helpers change
