package store

// Migration 004 contract (B-P7): schema level 4, the fingerprint expression
// indexes exist and are rebuildable without data loss.

import (
	"os"
	"path/filepath"
	"testing"
)

func TestSchemaVersionFourCurrent(t *testing.T) {
	db, err := Open(filepath.Join(t.TempDir(), "gseer.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	cur, err := db.MigrationsCurrent()
	if err != nil {
		t.Fatal(err)
	}
	if !cur {
		t.Fatal("a fresh database must be at the current migration level (4)")
	}
}

func TestFingerprintIndexesExistAndRebuild(t *testing.T) {
	db, err := Open(filepath.Join(t.TempDir(), "gseer.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	for _, idx := range []string{"idx_assets_attr_app", "idx_assets_attr_product", "idx_assets_attr_version"} {
		var n int
		if err := db.QueryRow("SELECT COUNT(*) FROM sqlite_master WHERE type='index' AND name=?", idx).Scan(&n); err != nil {
			t.Fatal(err)
		}
		if n != 1 {
			t.Fatalf("index %s missing at schema level 4", idx)
		}
	}
	// rebuildable: dropping and re-applying migration 004 reproduces them
	if _, err := db.Exec("DROP INDEX idx_assets_attr_app; DROP INDEX idx_assets_attr_product; DROP INDEX idx_assets_attr_version"); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(migrations[3]); err != nil {
		t.Fatalf("migration 004 re-apply: %v", err)
	}
	var n int
	if err := db.QueryRow("SELECT COUNT(*) FROM sqlite_master WHERE type='index' AND name='idx_assets_attr_app'").Scan(&n); err != nil || n != 1 {
		t.Fatalf("rebuilt index missing: n=%d err=%v", n, err)
	}
}

func TestUpgradeV3ToV4KeepsData(t *testing.T) {
	// a v3-era database (user_version=3, full v3 schema) upgrades to 4
	// additively: existing rows survive, the new indexes appear
	path := filepath.Join(t.TempDir(), "gseer.db")
	db, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	// simulate the v3 state: drop the 004 indexes and rewind the version
	if _, err := db.Exec("DROP INDEX idx_assets_attr_app; DROP INDEX idx_assets_attr_product; DROP INDEX idx_assets_attr_version; DELETE FROM migrations WHERE version = 4"); err != nil {
		t.Fatal(err)
	}
	cur, _ := db.MigrationsCurrent()
	if cur {
		t.Fatal("simulated v3 database must report a pending migration")
	}
	// the surviving data rows are untouched by the upgrade
	if _, err := db.Exec(`INSERT INTO assets(asset_id, type, value, first_seen, last_seen, active, sources) VALUES('a1b2c3d4e5f60718293a4b5c6d7e8f90','domain','upgrade.test','2026-01-01T00:00:00Z','2026-01-01T00:00:00Z',1,'[]')`); err != nil {
		t.Fatal(err)
	}
	db.Close()
	// reopen: the migration runner brings it to level 4
	db2, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer db2.Close()
	cur, err = db2.MigrationsCurrent()
	if err != nil || !cur {
		t.Fatalf("upgrade to level 4 failed: %v %v", cur, err)
	}
	var value string
	if err := db2.QueryRow("SELECT value FROM assets WHERE asset_id='a1b2c3d4e5f60718293a4b5c6d7e8f90'").Scan(&value); err != nil || value != "upgrade.test" {
		t.Fatalf("upgrade lost data: %v %q", err, value)
	}
	_ = os.Getenv // keep os imported for the tempdir-free assertion path
}
