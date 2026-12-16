package engine

import (
	"path/filepath"
	"testing"

	"github.com/Lutfifakee-Project/gseer/internal/packloader"
	"github.com/Lutfifakee-Project/gseer/internal/store"
	"github.com/Lutfifakee-Project/gseer/internal/testsupport"
)

// asnDB seeds a database with ip/cidr records carrying attrs.asn so the
// asn:/prefix: filters can be exercised end to end (P2-1, additive grammar).
func asnDB(t *testing.T) *store.DB {
	t.Helper()
	db, err := store.Open(filepath.Join(t.TempDir(), "gseer.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	packDir, err := testsupport.WriteFixturePackV2(filepath.Join(t.TempDir(), "pack"), "2.0.0", "snap-asn-1",
		"6265ac770270cfd2262423554c39a685b432e8dd", []testsupport.Spec{
			{Type: "ip", Value: "1.1.1.1", Attrs: map[string]any{"asn": "13335"}},
			{Type: "ip", Value: "8.8.8.8", Attrs: map[string]any{"asn": 15169}},
			{Type: "ip", Value: "9.9.9.9", Attrs: map[string]any{"asn": "AS19281"}},
			{Type: "cidr", Value: "1.0.0.0/24", Attrs: map[string]any{"asn": "13335"}},
			{Type: "cidr", Value: "8.8.8.0/24", Attrs: map[string]any{"asn": 15169}},
			// stale asset: seen only in an older run → inactive in this pack;
			// pins the asn: disjunction precedence (F5, review 2026-12-08)
			{Type: "cidr", Value: "10.0.0.0/8", Attrs: map[string]any{"asn": 3356}, Obs: []string{"2026-06-01T00:00:00Z"}},
			{Type: "ip", Value: "198.51.100.1", Obs: []string{"2026-12-01T00:00:00Z"}},
		})
	if err != nil {
		t.Fatal(err)
	}
	p, err := packloader.Open(packDir)
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	if _, err := db.IngestStream(p); err != nil {
		t.Fatal(err)
	}
	return db
}

func TestASNFilter(t *testing.T) {
	db := asnDB(t)
	res := runSearch(t, db, "asn:13335")
	if res.Total != 2 {
		t.Fatalf("asn:13335 must hit the ip and the cidr, got %d (%+v)", res.Total, res.Results)
	}
	res = runSearch(t, db, "asn:15000-15200")
	if res.Total != 2 {
		t.Fatalf("asn range must hit both 15169 records, got %d", res.Total)
	}
	res = runSearch(t, db, "asn:19000-20000")
	if res.Total != 1 || res.Results[0].Value != "9.9.9.9" {
		t.Fatalf("asn range must hit the 19281 ip, got %d (%+v)", res.Total, res.Results)
	}
	res = runSearch(t, db, "asn:AS19281")
	if res.Total != 1 || res.Results[0].Value != "9.9.9.9" {
		t.Fatalf("AS-prefixed single query wrong: %+v", res.Results)
	}
	// F5 precedence: asn: combined with another term must not bypass the
	// other filter for cidr results (un-parenthesized OR would)
	res = runSearch(t, db, "asn:13335 type:ip")
	if res.Total != 1 || res.Results[0].Value != "1.1.1.1" {
		t.Fatalf("asn:13335 type:ip must be the conjunction, got %d (%+v)", res.Total, res.Results)
	}
	// F5 stale: the inactive 10.0.0.0/8 (asn 3356) must not leak into the
	// default (active-only) result set
	res = runSearch(t, db, "asn:3300-3400")
	if res.Total != 0 {
		t.Fatalf("inactive asset must not leak via asn: filter, got %d (%+v)", res.Total, res.Results)
	}
	staleQ, _ := ParseQuery("asn:3300-3400")
	staleQ.IncludeStale = true
	staleQ.Limit = 10
	if res, err := Search(db, staleQ); err != nil || res.Total != 1 {
		t.Fatalf("include-stale must find the inactive asset: %d (err %v)", res.Total, err)
	}
	// validation happens at Search time (consistent with the other fields)
	parsed, _ := ParseQuery("asn:0")
	parsed.Limit = 10
	if _, err := Search(db, parsed); err == nil {
		t.Fatal("asn:0 must be rejected")
	}
	parsed, _ = ParseQuery("asn:200-100")
	parsed.Limit = 10
	if _, err := Search(db, parsed); err == nil {
		t.Fatal("inverted range must be rejected")
	}
}

func TestPrefixFilter(t *testing.T) {
	db := asnDB(t)
	res := runSearch(t, db, "prefix:1.0.0.0/24")
	if res.Total != 1 || res.Results[0].Value != "1.0.0.0/24" {
		t.Fatalf("prefix filter wrong: %+v", res.Results)
	}
	// a delegated-style cidr WITHOUT attrs.asn is not an announced prefix
	packDir, err := testsupport.WriteFixturePackV2(filepath.Join(t.TempDir(), "pack2"), "2.0.0", "snap-asn-2",
		"6265ac770270cfd2262423554c39a685b432e8dd", []testsupport.Spec{
			{Type: "cidr", Value: "203.0.113.0/24"}, // no asn attr → no prefix_announce row
		})
	if err != nil {
		t.Fatal(err)
	}
	p, err := packloader.Open(packDir)
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	if _, err := db.IngestStream(p); err != nil {
		t.Fatal(err)
	}
	res = runSearch(t, db, "prefix:203.0.113.0/24")
	if res.Total != 0 {
		t.Fatalf("unannounced prefix must not match prefix:, got %d", res.Total)
	}
	res = runSearch(t, db, "cidr:203.0.113.0/24")
	if res.Total != 1 {
		t.Fatalf("same prefix must match cidr: (delegated semantics), got %d", res.Total)
	}
}
