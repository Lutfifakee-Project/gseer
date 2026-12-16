package engine

import (
	"encoding/json"
	"path/filepath"
	"testing"

	"github.com/Lutfifakee-Project/gseer/internal/packloader"
	"github.com/Lutfifakee-Project/gseer/internal/store"
	"github.com/Lutfifakee-Project/gseer/internal/testsupport"
)

func searchDB(t *testing.T) *store.DB {
	t.Helper()
	db, err := store.Open(filepath.Join(t.TempDir(), "gseer.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	pack, err := testsupport.WriteFixturePack(filepath.Join(t.TempDir(), "pack"), "1.0.0", "snap-e1", []testsupport.Spec{
		// one collection run (2026-12-01T10:00:00Z) observes everything below;
		// old.example.org was only seen in an older run → inactive in this pack
		{Type: "ip", Value: "192.0.2.1", Obs: []string{"2026-12-01T10:00:00Z"}},
		{Type: "ip", Value: "198.51.100.7", Obs: []string{"2026-12-01T10:00:00Z"}},
		{Type: "cidr", Value: "198.51.100.0/24", Obs: []string{"2026-12-01T10:00:00Z"}},
		{Type: "domain", Value: "example.com", Obs: []string{"2026-12-01T10:00:00Z"}},
		{Type: "domain", Value: "sub.example.com", Obs: []string{"2026-12-01T10:00:00Z"}},
		{Type: "domain", Value: "old.example.org", Obs: []string{"2026-11-20T10:00:00Z"}},
		{Type: "service", Value: "https", Attrs: map[string]any{"protocol": "tcp", "port": 443}, Obs: []string{"2026-12-01T10:00:00Z"}},
		{Type: "service", Value: "http", Attrs: map[string]any{"protocol": "tcp", "port": 80}, Obs: []string{"2026-12-01T10:00:00Z"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	p, err := packloader.Open(pack)
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	if _, err := db.IngestStream(p); err != nil {
		t.Fatal(err)
	}
	return db
}

func runSearch(t *testing.T, db *store.DB, q string) *Result {
	t.Helper()
	parsed, err := ParseQuery(q)
	if err != nil {
		t.Fatalf("parse %q: %v", q, err)
	}
	parsed.Limit = 50
	res, err := Search(db, parsed)
	if err != nil {
		t.Fatalf("search %q: %v", q, err)
	}
	return res
}

func TestParseQueryValidAndInvalid(t *testing.T) {
	if _, err := ParseQuery("ip 192.0.2.1 country US"); err != nil {
		t.Fatalf("valid query rejected: %v", err)
	}
	if _, err := ParseQuery("bogusfield:1"); err == nil {
		t.Fatal("unknown field accepted")
	}
	if _, err := ParseQuery("ip:"); err == nil {
		t.Fatal("empty value accepted")
	}
}

func TestSearchTLDField(t *testing.T) {
	db, err := store.Open(filepath.Join(t.TempDir(), "gseer.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	pack, err := testsupport.WriteFixturePack(filepath.Join(t.TempDir(), "pack"), "1.0.0", "snap-tld", []testsupport.Spec{
		{Type: "domain", Value: "detiknews.com", Attrs: map[string]any{"tld": "com"}, Obs: []string{"2026-12-01T10:00:00Z"}},
		{Type: "domain", Value: "kompas.id", Attrs: map[string]any{"tld": "id"}, Obs: []string{"2026-12-01T10:00:00Z"}},
		{Type: "domain", Value: "tokopedia.link", Attrs: map[string]any{"tld": "id"}, Obs: []string{"2026-12-01T10:00:00Z"}},
		{Type: "domain", Value: "heise.de", Attrs: map[string]any{"tld": "de"}, Obs: []string{"2026-12-01T10:00:00Z"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	p, err := packloader.Open(pack)
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	if _, err := db.IngestStream(p); err != nil {
		t.Fatal(err)
	}

	if r := runSearch(t, db, "tld=id"); r.Total != 2 {
		t.Fatalf("tld=id: total %d, want 2", r.Total)
	}
	if r := runSearch(t, db, "tld=.id"); r.Total != 2 {
		t.Fatalf("tld=.id (leading dot): total %d, want 2", r.Total)
	}
	if r := runSearch(t, db, "tld=de"); r.Total != 1 || r.Results[0].Value != "heise.de" {
		t.Fatalf("tld=de: total %d, want heise.de only", r.Total)
	}
	if r := runSearch(t, db, "tld=zz"); r.Total != 0 {
		t.Fatalf("tld=zz: total %d, want 0 (honest absence)", r.Total)
	}
	// B-P7: "tld" IS now a known field, so tld=id parses as a field term;
	// an UNKNOWN field token (tldx=id) must stay a bare term, never an error.
	if _, err := ParseQuery("tldx=id"); err != nil {
		t.Fatalf("unknown field must fall through to bare term: %v", err)
	}
}

func TestSearchIPDomainPortService(t *testing.T) {
	db := searchDB(t)
	if r := runSearch(t, db, "ip 192.0.2.1"); r.Total != 1 || r.Results[0].Value != "192.0.2.1" {
		t.Fatalf("ip search: %+v", r.Results)
	}
	if r := runSearch(t, db, "domain example.com"); r.Total != 1 {
		t.Fatalf("domain exact: %d", r.Total)
	}
	if r := runSearch(t, db, "domain *.example.com"); r.Total != 2 {
		t.Fatalf("domain wildcard: %d (%v)", r.Total, r.Results)
	}
	if r := runSearch(t, db, "port 443"); r.Total != 1 || r.Results[0].Value != "https" {
		t.Fatalf("port search: %+v", r.Results)
	}
	if r := runSearch(t, db, "service htt"); r.Total < 2 {
		t.Fatalf("service substring: %d", r.Total)
	}
	if r := runSearch(t, db, "net 198.51.100.42"); r.Total != 1 || r.Results[0].Value != "198.51.100.0/24" {
		t.Fatalf("net containment: %+v", r.Results)
	}
	if r := runSearch(t, db, "192.0.2.1"); r.Total != 1 {
		t.Fatalf("bare ip: %d", r.Total)
	}
	if r := runSearch(t, db, "sub.example.com"); r.Total != 1 {
		t.Fatalf("bare domain: %d", r.Total)
	}
}

func TestSearchStaleAndFilters(t *testing.T) {
	db := searchDB(t)
	// old.example.org only observed in a past snapshot → inactive
	r := runSearch(t, db, "old.example.org")
	if r.Total != 0 {
		t.Fatalf("stale asset leaked into default search: %+v", r.Results)
	}
	parsed, err := ParseQuery("old.example.org")
	if err != nil {
		t.Fatal(err)
	}
	parsed.IncludeStale = true
	parsed.Limit = 50
	r, err = Search(db, parsed)
	if err != nil {
		t.Fatal(err)
	}
	if r.Total != 1 {
		t.Fatal("include-stale did not surface stale asset")
	}
	if r.Results[0].Active {
		t.Fatal("stale asset flagged active")
	}
	if r := runSearch(t, db, "type:domain"); r.Total != 2 {
		t.Fatalf("type filter: %d (stale excluded by default)", r.Total)
	}
	if r := runSearch(t, db, "type:service port 443"); r.Total != 1 {
		t.Fatalf("combined terms: %d", r.Total)
	}
}

func TestSearchHistoryAndPaginationDeterminism(t *testing.T) {
	db := searchDB(t)
	r := runSearch(t, db, "sub.example.com")
	parsed, _ := ParseQuery("sub.example.com")
	parsed.History = true
	parsed.Limit = 50
	rh, err := Search(db, parsed)
	if err != nil {
		t.Fatal(err)
	}
	if len(rh.History) == 0 {
		t.Fatal("history empty")
	}
	_ = r

	// pagination determinism: same query twice → same order
	r1 := runSearch(t, db, "type:domain")
	r2 := runSearch(t, db, "type:domain")
	b1, _ := json.Marshal(r1.Results)
	b2, _ := json.Marshal(r2.Results)
	if string(b1) != string(b2) {
		t.Fatal("search results not deterministic")
	}
	// offset walks pages without overlap (2 active domains, limit 1)
	parsedAll, _ := ParseQuery("type:domain")
	parsedAll.Limit = 1
	var pages [][]AssetRow
	for off := 0; off < 3; off++ {
		parsedAll.Offset = off
		rp, err := Search(db, parsedAll)
		if err != nil {
			t.Fatal(err)
		}
		pages = append(pages, rp.Results)
	}
	if len(pages[0]) != 1 || len(pages[1]) != 1 {
		t.Fatalf("pagination broken: %v %v", pages[0], pages[1])
	}
	if len(pages[2]) != 0 {
		t.Fatalf("offset beyond total returned rows: %v", pages[2])
	}
	if pages[0][0].AssetID == pages[1][0].AssetID {
		t.Fatal("offset ignored")
	}
}
