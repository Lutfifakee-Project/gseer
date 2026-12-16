package updater

import (
	"database/sql"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/Lutfifakee-Project/gseer/internal/config"
	"github.com/Lutfifakee-Project/gseer/internal/testsupport"
)

func testConfig(t *testing.T) *config.Config {
	t.Helper()
	home := t.TempDir()
	t.Setenv("GSEER_HOME", home)
	cfg := &config.Config{Home: home}
	cfg.Update.TimeoutSeconds = 30
	cfg.Update.FreshnessWarnDays = 30
	return cfg
}

func snapID(t *testing.T, path string) string {
	t.Helper()
	db, err := sql.Open("sqlite", "file:"+path+"?_pragma=busy_timeout(5000)")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var snap string
	_ = db.QueryRow(`SELECT v FROM meta WHERE k='dataset.snapshot_id'`).Scan(&snap)
	return snap
}

func TestUpdateFreshThenAtomicSwap(t *testing.T) {
	cfg := testConfig(t)
	pack, err := testsupport.WriteFixturePack(filepath.Join(t.TempDir(), "pack"), "1.0.0", "snap-u1", []testsupport.Spec{
		{Type: "ip", Value: "192.0.2.1"},
		{Type: "service", Value: "https", Attrs: map[string]any{"protocol": "tcp", "port": 443}},
	})
	if err != nil {
		t.Fatal(err)
	}
	res, err := Update(cfg, pack)
	if err != nil {
		t.Fatalf("update: %v", err)
	}
	if res.Action != "updated" || res.After != "snap-u1" {
		t.Fatalf("result wrong: %+v", res)
	}
	if got := snapID(t, cfg.DBPath()); got != "snap-u1" {
		t.Fatalf("db snapshot = %q", got)
	}
	// previous db must not exist on first update
	if _, err := os.Stat(cfg.PreviousDBPath()); !os.IsNotExist(err) {
		t.Fatal("unexpected previous db on fresh install")
	}
}

func TestFailedIngestPreservesPreviousDataset(t *testing.T) {
	cfg := testConfig(t)
	pack1, _ := testsupport.WriteFixturePack(filepath.Join(t.TempDir(), "p1"), "1.0.0", "snap-good", []testsupport.Spec{
		{Type: "ip", Value: "192.0.2.1"},
	})
	if _, err := Update(cfg, pack1); err != nil {
		t.Fatal(err)
	}
	// corrupt pack: valid structure, broken hash
	pack2dir, _ := testsupport.WriteFixturePack(filepath.Join(t.TempDir(), "p2"), "1.0.0", "snap-bad", []testsupport.Spec{
		{Type: "ip", Value: "192.0.2.2"},
	})
	obsPath := filepath.Join(pack2dir, "observations.jsonl")
	b, _ := os.ReadFile(obsPath)
	for i := 10; i < len(b); i++ {
		if b[i] == '1' {
			b[i] = '9'
			break
		}
	}
	os.WriteFile(obsPath, b, 0o644)
	if _, err := Update(cfg, pack2dir); err == nil {
		t.Fatal("corrupt pack accepted")
	}
	// previous dataset must remain intact and usable
	if got := snapID(t, cfg.DBPath()); got != "snap-good" {
		t.Fatalf("previous dataset replaced by failed update: %q", got)
	}
	// journal must be cleared
	if _, err := os.Stat(cfg.JournalPath()); !os.IsNotExist(err) {
		t.Fatal("journal not cleared after failed update")
	}
}

func TestUpdateRetentionAcrossSnapshotsAndRollback(t *testing.T) {
	cfg := testConfig(t)
	pack1, _ := testsupport.WriteFixturePack(filepath.Join(t.TempDir(), "p1"), "1.0.0", "snap-a", []testsupport.Spec{
		{Type: "ip", Value: "192.0.2.1", Obs: []string{"2026-12-01T10:00:00Z"}},
		{Type: "domain", Value: "example.com"},
	})
	pack2, _ := testsupport.WriteFixturePack(filepath.Join(t.TempDir(), "p2"), "1.0.0", "snap-b", []testsupport.Spec{
		{Type: "domain", Value: "example.com", Obs: []string{"2026-12-03T10:00:00Z"}},
	})
	if _, err := Update(cfg, pack1); err != nil {
		t.Fatal(err)
	}
	res, err := Update(cfg, pack2)
	if err != nil {
		t.Fatalf("second update: %v", err)
	}
	if res.Action != "updated" || res.Before != "snap-a" || res.After != "snap-b" {
		t.Fatalf("update chain wrong: %+v", res)
	}
	// history retained: 192.0.2.1 observation still present, asset stale
	db, err := sql.Open("sqlite", "file:"+cfg.DBPath()+"?_pragma=busy_timeout(5000)")
	if err != nil {
		t.Fatal(err)
	}
	var obsN, staleN int
	_ = db.QueryRow(`SELECT COUNT(*) FROM observations`).Scan(&obsN)
	_ = db.QueryRow(`SELECT COUNT(*) FROM assets WHERE active=0 AND value='192.0.2.1'`).Scan(&staleN)
	db.Close()
	if obsN != 3 {
		t.Fatalf("history lost across update: obs=%d", obsN)
	}
	if staleN != 1 {
		t.Fatal("stale marking wrong across update")
	}
	// rollback returns to snap-a
	rb, err := Rollback(cfg)
	if err != nil {
		t.Fatalf("rollback: %v", err)
	}
	if rb.Action != "rolled-back" || rb.After != "snap-a" {
		t.Fatalf("rollback wrong: %+v", rb)
	}
	if got := snapID(t, cfg.DBPath()); got != "snap-a" {
		t.Fatalf("rollback did not restore: %q", got)
	}
}

func TestRecoveryFromStagedJournalCompletesUpdate(t *testing.T) {
	cfg := testConfig(t)
	pack, _ := testsupport.WriteFixturePack(filepath.Join(t.TempDir(), "pack"), "1.0.0", "snap-rec", []testsupport.Spec{
		{Type: "domain", Value: "example.net"},
	})
	// simulate: staging fully ingested, then crash before swap
	staging := cfg.DBPath() + ".staging"
	stDB, err := openOrCreate(staging)
	if err != nil {
		t.Fatal(err)
	}
	p, err := openPackForTest(pack)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := stDB.IngestStream(p); err != nil {
		t.Fatal(err)
	}
	if err := stDB.Close(); err != nil {
		t.Fatal(err)
	}
	if err := checkpointStaging(staging); err != nil {
		t.Fatal(err)
	}
	journal := Journal{StartedAt: "2026-12-06T00:00:00Z", StagingPath: staging, Source: pack, State: "staged"}
	jb, _ := json.Marshal(journal)
	if err := os.WriteFile(cfg.JournalPath(), jb, 0o600); err != nil {
		t.Fatal(err)
	}
	// recovery must complete the swap
	rec, err := Recover(cfg)
	if err != nil {
		t.Fatalf("recover: %v", err)
	}
	if rec == nil || rec.Action != "recovered" || rec.After != "snap-rec" {
		t.Fatalf("recover result wrong: %+v", rec)
	}
	if got := snapID(t, cfg.DBPath()); got != "snap-rec" {
		t.Fatalf("recovery incomplete: %q", got)
	}
	if _, err := os.Stat(cfg.JournalPath()); !os.IsNotExist(err) {
		t.Fatal("journal not cleared after recovery")
	}
}

func TestRecoveryFromIncompleteUpdateDiscardsStaging(t *testing.T) {
	cfg := testConfig(t)
	pack1, _ := testsupport.WriteFixturePack(filepath.Join(t.TempDir(), "p1"), "1.0.0", "snap-keep", []testsupport.Spec{
		{Type: "ip", Value: "192.0.2.1"},
	})
	if _, err := Update(cfg, pack1); err != nil {
		t.Fatal(err)
	}
	// simulate crash mid-ingest: staging file exists, journal says ingesting
	staging := cfg.DBPath() + ".staging"
	os.WriteFile(staging, []byte("partial garbage, not a db"), 0o644)
	journal := Journal{StartedAt: "2026-12-06T00:00:00Z", StagingPath: staging, Source: "x", State: "ingesting"}
	jb, _ := json.Marshal(journal)
	os.WriteFile(cfg.JournalPath(), jb, 0o600)

	rec, err := Recover(cfg)
	if err != nil {
		t.Fatalf("recover: %v", err)
	}
	if rec == nil {
		t.Fatal("no recovery performed")
	}
	if _, err := os.Stat(staging); !os.IsNotExist(err) {
		t.Fatal("staging not discarded")
	}
	if _, err := os.Stat(cfg.JournalPath()); !os.IsNotExist(err) {
		t.Fatal("journal not discarded")
	}
	if got := snapID(t, cfg.DBPath()); got != "snap-keep" {
		t.Fatalf("previous dataset damaged: %q", got)
	}
}
