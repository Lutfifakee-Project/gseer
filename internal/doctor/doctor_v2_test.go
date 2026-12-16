package doctor

import (
	"fmt"
	"path/filepath"
	"testing"

	"github.com/Lutfifakee-Project/gseer/internal/config"
	"github.com/Lutfifakee-Project/gseer/internal/packloader"
	"github.com/Lutfifakee-Project/gseer/internal/store"
	"github.com/Lutfifakee-Project/gseer/internal/testsupport"
)

// TestDoctorReadsActualMigrationLevelAndPackSchema pins D-6 (ratified): the
// schema check compares against store.SchemaVersion (dynamic, not a
// hardcoded 1) and a new informational pack-schema check reports the
// ingested pack's manifest schema. No flags or exit-code behavior change.
func TestDoctorReadsActualMigrationLevelAndPackSchema(t *testing.T) {
	home := t.TempDir()
	cfg := &config.Config{Home: home}
	cfg.Update.Source = filepath.Join(home, "pack")
	cfg.Update.TimeoutSeconds = 30
	cfg.Update.FreshnessWarnDays = 30

	// ingest a v1 fixture pack at the real store level
	p, err := testsupport.WriteFixturePack(filepath.Join(home, "pack"), "1.0.0", "snap-doc", []testsupport.Spec{
		{Type: "ip", Value: "192.0.2.41"},
	})
	if err != nil {
		t.Fatal(err)
	}
	db, err := store.Open(cfg.DBPath())
	if err != nil {
		t.Fatal(err)
	}
	pk, err := packloader.Open(p)
	if err != nil {
		t.Fatal(err)
	}
	defer pk.Close()
	if _, err := db.IngestStream(pk); err != nil {
		t.Fatal(err)
	}
	db.Close()

	rep, err := Run(cfg, false)
	if err != nil {
		t.Fatal(err)
	}
	foundSchema, foundPack := false, false
	for _, c := range rep.Checks {
		switch c.ID {
		case "schema":
			foundSchema = true
			if c.Status != StatusOK {
				t.Fatalf("schema check must be OK at the actual level: %+v", c)
			}
			if c.Summary != "schema migration level current" || c.Detail != fmt.Sprintf("level %d", store.SchemaVersion) {
				t.Fatalf("schema check must report the dynamic current level: %+v", c)
			}
		case "pack-schema":
			foundPack = true
			if c.Detail != "gseer.dataset-manifest/v1" {
				t.Fatalf("pack-schema check must report the ingested pack schema: %+v", c)
			}
		}
	}
	if !foundSchema {
		t.Fatal("schema check missing from doctor report")
	}
	if !foundPack {
		t.Fatal("pack-schema informational check missing from doctor report")
	}
	if rep.Failures != 0 {
		t.Fatalf("doctor must stay healthy on a level-2 DB: %+v", rep.Checks)
	}
}
