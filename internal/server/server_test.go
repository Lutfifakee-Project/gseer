package server

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/Lutfifakee-Project/gseer/internal/config"
	"github.com/Lutfifakee-Project/gseer/internal/store"
)

// seedDB builds a small dataset with one ip, one cidr, one service and the
// meta rows the handlers read.
func seedDB(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "gseer.db")
	db, err := store.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	db.Close()
	raw, err := sql.Open("sqlite", "file:"+dbPath+"?_pragma=busy_timeout(5000)")
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	rows := [][3]string{
		{"ip", "8.8.8.8"},
		{"cidr", "8.8.8.0/24"},
		{"service", "_443._tcp.dns.google"},
	}
	for i, r := range rows {
		if _, err := raw.Exec(`INSERT INTO assets(asset_id, type, value, first_seen, last_seen, active) VALUES (?, ?, ?, '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z', 1)`,
			fmt.Sprintf("seed-%d", i), r[0], r[1]); err != nil {
			t.Fatal(err)
		}
	}
	// service search reads the service_ports accelerator
	if _, err := raw.Exec(`INSERT INTO service_ports(asset_id, protocol, port) VALUES ('seed-2', 'tcp', 443)`); err != nil {
		t.Fatal(err)
	}
	if _, err := raw.Exec(`INSERT OR REPLACE INTO meta(k, v) VALUES
		('dataset.snapshot_id', 'snap-test-1'),
		('dataset.version', '2.3.0-test'),
		('dataset.assets', '3'),
		('dataset.freshness.newest', '2026-01-01T00:00:00Z')`); err != nil {
		t.Fatal(err)
	}
	return dbPath
}

func testConfig() *config.Config {
	c := &config.Config{}
	c.Search.Limit = 10
	c.Search.MaxLimit = 1000
	return c
}

func TestServeHealthAndSearch(t *testing.T) {
	s, err := New(seedDB(t), testConfig())
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	ts := httptest.NewServer(s.Handler())
	defer ts.Close()

	// health
	resp, err := http.Get(ts.URL + "/health")
	if err != nil {
		t.Fatal(err)
	}
	var h map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&h); err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if h["status"] != "ok" || h["uptime_sec"] == nil {
		t.Fatalf("bad health body: %v", h)
	}
	ds := h["dataset"].(map[string]any)
	if ds["snapshot"] != "snap-test-1" || ds["ready"] != true {
		t.Fatalf("bad health dataset: %v", ds)
	}

	// search: service port 443
	resp, err = http.Get(ts.URL + "/search?q=" + "port%20443")
	if err != nil {
		t.Fatal(err)
	}
	var body map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("search status %d: %v", resp.StatusCode, body)
	}
	if body["total"].(float64) < 1 {
		t.Fatalf("expected >=1 service match, got %v", body)
	}
	if body["query"] != "port 443" {
		t.Fatalf("query echo wrong: %v", body["query"])
	}

	// errors
	if resp, err = http.Get(ts.URL + "/search?q="); err != nil || resp.StatusCode != 400 {
		t.Fatalf("empty q must be 400 (err=%v)", err)
	}
	resp.Body.Close()
	if resp, err = http.Get(ts.URL + "/search?q=port%20443&limit=-1"); err != nil || resp.StatusCode != 400 {
		t.Fatalf("negative limit must be 400 (err=%v)", err)
	}
	resp.Body.Close()
	if resp, err = http.Get(ts.URL + "/nope"); err != nil || resp.StatusCode != 404 {
		t.Fatalf("unknown route must be 404 (err=%v)", err)
	}
	resp.Body.Close()
}

// TestServeReopen covers the P2-4c update flow: after `gseer update`
// rewrites the store, Reopen swaps the handle atomically and /health +
// /search reflect the new snapshot.
func TestServeReopen(t *testing.T) {
	dir := t.TempDir()
	dbPath := seedDBSnapshot(t, dir, "snap-test-1")
	s, err := New(dbPath, testConfig())
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	ts := httptest.NewServer(s.Handler())
	defer ts.Close()

	resp, err := http.Get(ts.URL + "/health")
	if err != nil {
		t.Fatal(err)
	}
	var h map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&h)
	resp.Body.Close()
	if h["dataset"].(map[string]any)["snapshot"] != "snap-test-1" {
		t.Fatalf("initial snapshot wrong: %v", h)
	}

	// simulate the update: a fresh store replaces the file in place
	newPath := seedDBSnapshot(t, dir, "snap-test-2")
	if err := os.Rename(newPath, dbPath); err != nil {
		t.Fatal(err)
	}
	if err := s.Reopen(); err != nil {
		t.Fatalf("reopen: %v", err)
	}

	resp, err = http.Get(ts.URL + "/health")
	if err != nil {
		t.Fatal(err)
	}
	_ = json.NewDecoder(resp.Body).Decode(&h)
	resp.Body.Close()
	if h["dataset"].(map[string]any)["snapshot"] != "snap-test-2" {
		t.Fatalf("snapshot after reopen wrong: %v", h)
	}
}

// seedDBSnapshot builds a minimal dataset with one service asset and a
// given snapshot id.
func seedDBSnapshot(t *testing.T, dir, snapshot string) string {
	t.Helper()
	dbPath := filepath.Join(dir, "gseer-"+snapshot+".db")
	db, err := store.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	db.Close()
	raw, err := sql.Open("sqlite", "file:"+dbPath+"?_pragma=busy_timeout(5000)")
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	if _, err := raw.Exec(`INSERT INTO assets(asset_id, type, value, first_seen, last_seen, active) VALUES ('seed-2', 'service', '_443._tcp.dns.google', '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z', 1)`); err != nil {
		t.Fatal(err)
	}
	if _, err := raw.Exec(`INSERT INTO service_ports(asset_id, protocol, port) VALUES ('seed-2', 'tcp', 443)`); err != nil {
		t.Fatal(err)
	}
	if _, err := raw.Exec(`INSERT OR REPLACE INTO meta(k, v) VALUES
		('dataset.snapshot_id', '` + snapshot + `'),
		('dataset.version', '2.4.0-test'),
		('dataset.assets', '1'),
		('dataset.freshness.newest', '2026-01-01T00:00:00Z')`); err != nil {
		t.Fatal(err)
	}
	return dbPath
}
