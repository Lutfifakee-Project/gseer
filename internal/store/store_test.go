package store

import (
	"path/filepath"
	"testing"

	"github.com/Lutfifakee-Project/gseer/internal/packloader"
	"github.com/Lutfifakee-Project/gseer/internal/testsupport"
)

func ingest(t *testing.T, db *DB, packPath string) *IngestResult {
	t.Helper()
	p, err := packloader.Open(packPath)
	if err != nil {
		t.Fatalf("open pack: %v", err)
	}
	defer p.Close()
	res, err := db.IngestStream(p)
	if err != nil {
		t.Fatalf("ingest: %v", err)
	}
	return res
}

func TestMigrationsAndIngest(t *testing.T) {
	db, err := Open(filepath.Join(t.TempDir(), "gseer.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	cur, _ := db.MigrationsCurrent()
	if !cur {
		t.Fatal("migrations not current after open")
	}
	specs := []testsupport.Spec{
		{Type: "ip", Value: "192.0.2.1"},
		{Type: "domain", Value: "example.com"},
		{Type: "service", Value: "https", Attrs: map[string]any{"protocol": "tcp", "port": 443}},
		{Type: "cidr", Value: "198.51.100.0/24"},
	}
	pack, err := testsupport.WriteFixturePack(filepath.Join(t.TempDir(), "pack"), "1.0.0", "snap-a", specs)
	if err != nil {
		t.Fatal(err)
	}
	res := ingest(t, db, pack)
	if res.NewObservations != 4 || res.NewAssets != 4 || res.ServicePorts != 1 {
		t.Fatalf("ingest result wrong: %+v", res)
	}
	var assetN, obsN int
	_ = db.QueryRow(`SELECT COUNT(*) FROM assets`).Scan(&assetN)
	_ = db.QueryRow(`SELECT COUNT(*) FROM observations`).Scan(&obsN)
	if assetN != 4 || obsN != 4 {
		t.Fatalf("rows wrong: assets=%d obs=%d", assetN, obsN)
	}
}

func TestIngestIsIdempotentAndAppendOnly(t *testing.T) {
	db, err := Open(filepath.Join(t.TempDir(), "gseer.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	specs := []testsupport.Spec{
		{Type: "domain", Value: "example.com", Obs: []string{"2026-12-01T10:00:00Z", "2026-12-02T10:00:00Z"}},
	}
	pack, _ := testsupport.WriteFixturePack(filepath.Join(t.TempDir(), "pack1"), "1.0.0", "snap-x", specs)
	r1 := ingest(t, db, pack)
	if r1.NewObservations != 2 {
		t.Fatalf("first ingest: %+v", r1)
	}
	// same pack again: snapshot id matches → no-op
	r2 := ingest(t, db, pack)
	if r2.NewObservations != 0 {
		t.Fatalf("duplicate ingest inserted rows: %+v", r2)
	}
	var obsN int
	_ = db.QueryRow(`SELECT COUNT(*) FROM observations`).Scan(&obsN)
	if obsN != 2 {
		t.Fatalf("history changed: %d", obsN)
	}
}

func TestUpdateRetainsHistoryAndMarksStale(t *testing.T) {
	db, err := Open(filepath.Join(t.TempDir(), "gseer.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	pack1, _ := testsupport.WriteFixturePack(filepath.Join(t.TempDir(), "p1"), "1.0.0", "snap-1", []testsupport.Spec{
		{Type: "ip", Value: "192.0.2.1"},
		{Type: "domain", Value: "example.com"},
	})
	pack2, _ := testsupport.WriteFixturePack(filepath.Join(t.TempDir(), "p2"), "1.0.0", "snap-2", []testsupport.Spec{
		// 192.0.2.1 NOT observed in snapshot 2 → must become stale, kept
		{Type: "domain", Value: "example.com", Obs: []string{"2026-12-02T10:00:00Z"}},
		{Type: "ip", Value: "192.0.2.2", Obs: []string{"2026-12-02T10:00:00Z"}},
	})
	ingest(t, db, pack1)
	ingest(t, db, pack2)

	var obsN int
	_ = db.QueryRow(`SELECT COUNT(*) FROM observations`).Scan(&obsN)
	if obsN != 4 { // 2 + 2 observations, nothing deleted
		t.Fatalf("history not retained: obs=%d", obsN)
	}
	var staleCount, activeCount int
	_ = db.QueryRow(`SELECT COUNT(*) FROM assets WHERE active=0 AND value='192.0.2.1'`).Scan(&staleCount)
	_ = db.QueryRow(`SELECT COUNT(*) FROM assets WHERE active=1 AND value='192.0.2.2'`).Scan(&activeCount)
	if staleCount != 1 {
		t.Fatal("unseen asset not marked stale")
	}
	if activeCount != 1 {
		t.Fatal("new asset not active")
	}
	// asset 192.0.2.1 must still exist (never deleted)
	var exists int
	_ = db.QueryRow(`SELECT COUNT(*) FROM assets WHERE value='192.0.2.1'`).Scan(&exists)
	if exists != 1 {
		t.Fatal("stale asset was deleted — retention violation")
	}
}
