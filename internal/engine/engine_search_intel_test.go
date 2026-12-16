package engine

// B-P7 search-intelligence contract tests (P2-0 restoration, per the
// reconstruction report §5): fingerprint-first app matching, strict
// product, semver-prefix version, protocol via attrs + service ports,
// hostname alias, explicit status, verbatim error messages, injection
// safety and pagination — all against the real store with a fixture pack.

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/Lutfifakee-Project/gseer/internal/packloader"
	"github.com/Lutfifakee-Project/gseer/internal/store"
	"github.com/Lutfifakee-Project/gseer/internal/testsupport"
)

func intelDB(t *testing.T) *store.DB {
	t.Helper()
	db, err := store.Open(filepath.Join(t.TempDir(), "gseer.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	pack, err := testsupport.WriteFixturePack(filepath.Join(t.TempDir(), "pack"), "1.0.0", "snap-intel", []testsupport.Spec{
		{Type: "domain", Value: "ma.tt", Attrs: map[string]any{"app": "wordpress", "version": "7.3-alpha-66027", "protocol": "https"}, Obs: []string{"2026-12-01T10:00:00Z"}},
		{Type: "domain", Value: "wp02.example.invalid", Attrs: map[string]any{"app": "WordPress", "product": "WordPress", "product_version": "6.4.2"}, Obs: []string{"2026-12-01T10:00:00Z"}},
		{Type: "domain", Value: "plain.example.invalid", Obs: []string{"2026-12-01T10:00:00Z"}},
		{Type: "domain", Value: "old.example.invalid", Obs: []string{"2026-11-20T10:00:00Z"}},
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

func TestSearchAppTermPrecedence(t *testing.T) {
	db := intelDB(t)
	// fingerprint-first: app=wordpress matches ONLY the attr-carrying
	// assets — the https/http services are never pulled in (their name
	// does not contain "wordpress", but the fallback must not widen the
	// result to every service either)
	res := runSearch(t, db, "app=wordpress")
	if res.Total != 2 {
		t.Fatalf("app=wordpress total = %d, want 2 (ma.tt + wp02)", res.Total)
	}
	// the fallback branch: app=ht matches the services by name substring
	res = runSearch(t, db, "app=ht")
	if res.Total != 2 {
		t.Fatalf("app=ht total = %d, want 2 (https + http services)", res.Total)
	}
}

func TestSearchAppTermCaseInsensitive(t *testing.T) {
	db := intelDB(t)
	for _, q := range []string{"app=WORDPRESS", "app=WordPress", "app=wordpress"} {
		res := runSearch(t, db, q)
		if res.Total != 2 {
			t.Fatalf("%s total = %d, want 2 (case-insensitive)", q, res.Total)
		}
	}
}

// runSearchExact is runSearch with the CLI --exact flag set.
func runSearchExact(t *testing.T, db *store.DB, q string) *Result {
	t.Helper()
	parsed, err := ParseQuery(q)
	if err != nil {
		t.Fatalf("parse %q: %v", q, err)
	}
	parsed.Limit = 50
	parsed.Exact = true // the CLI --exact flag (not a query token)
	res, err := Search(db, parsed)
	if err != nil {
		t.Fatalf("search %q: %v", q, err)
	}
	return res
}

func TestSearchAppExactNoFallback(t *testing.T) {
	db := intelDB(t)
	// --exact: no service-name fallback — only true attr matches
	res := runSearchExact(t, db, "app=wordpress")
	if res.Total != 2 {
		t.Fatalf("app=wordpress --exact total = %d, want 2", res.Total)
	}
	res = runSearchExact(t, db, "app=ht")
	if res.Total != 0 {
		t.Fatalf("app=ht --exact total = %d, want 0 (no app attr 'ht')", res.Total)
	}
}

func TestSearchVersionSemverPrefix(t *testing.T) {
	db := intelDB(t)
	if res := runSearch(t, db, "version=7.3"); res.Total != 1 {
		t.Fatalf("version=7.3 total = %d, want 1 (prefix of 7.3-alpha-66027)", res.Total)
	}
	if res := runSearch(t, db, "version=7.3-alpha-66027"); res.Total != 1 {
		t.Fatalf("exact version total = %d, want 1", res.Total)
	}
	if res := runSearch(t, db, "version=8"); res.Total != 0 {
		t.Fatalf("version=8 total = %d, want 0", res.Total)
	}
	// product_version is the other reserved version key
	if res := runSearch(t, db, "product_version=6.4"); res.Total != 1 {
		t.Fatalf("product_version=6.4 total = %d, want 1", res.Total)
	}
	if res := runSearch(t, db, "product=WordPress"); res.Total != 1 {
		t.Fatalf("product strict total = %d, want 1 (case-insensitive exact)", res.Total)
	}
}

func TestSearchHostnameAlias(t *testing.T) {
	db := intelDB(t)
	res := runSearch(t, db, "hostname=ma.tt")
	if res.Total != 1 || len(res.Results) != 1 || res.Results[0].Value != "ma.tt" {
		t.Fatalf("hostname alias wrong: %+v", res)
	}
}

func TestSearchProtocolTerm(t *testing.T) {
	db := intelDB(t)
	// attr protocol (domain) + service_ports accelerator (services)
	res := runSearch(t, db, "protocol=tcp")
	if res.Total != 2 {
		t.Fatalf("protocol=tcp total = %d, want 2 services (via service_ports)", res.Total)
	}
	res = runSearch(t, db, "protocol=https")
	if res.Total < 1 {
		t.Fatalf("protocol=https total = %d, want >= 1 (attr on ma.tt)", res.Total)
	}
}

func TestSearchStatusFilter(t *testing.T) {
	db := intelDB(t)
	if res := runSearch(t, db, "status=active"); res.Total != 5 {
		t.Fatalf("status=active total = %d, want 5 (old.example.invalid is stale)", res.Total)
	}
	if res := runSearch(t, db, "status=inactive"); res.Total != 1 {
		t.Fatalf("status=inactive total = %d, want 1", res.Total)
	}
	if res := runSearch(t, db, "status=stale"); res.Total != 1 {
		t.Fatalf("status=stale total = %d, want 1", res.Total)
	}
	if res := runSearch(t, db, "status=active hostname=ma.tt"); res.Total != 1 {
		t.Fatalf("status + field combination total = %d, want 1", res.Total)
	}
}

func TestSearchIntelErrorsVerbatim(t *testing.T) {
	_, err := ParseQuery("status=nope")
	if err == nil || !strings.Contains(err.Error(), `status "nope" must be active, inactive or stale`) {
		t.Fatalf("status error wrong: %v", err)
	}
	_, err = ParseQuery("zzz:1")
	if err == nil || !strings.Contains(err.Error(), "unknown query field") || !strings.Contains(err.Error(), "app, product, product_version, version, protocol, hostname, status") {
		t.Fatalf("unknown-field error wrong: %v", err)
	}
	_, err = ParseQuery("app=")
	if err == nil || !strings.Contains(err.Error(), "empty value") {
		t.Fatalf("empty-value error wrong: %v", err)
	}
}

func TestSearchInjectionBareEquals(t *testing.T) {
	db := intelDB(t)
	// an unknown field carrying '=' lands in the bare term (free text):
	// the injection payloads must parse, search and return zero rows
	for _, q := range []string{"total=0", "app=wordpress OR 1=1", "app=wordpress' OR '1'='1"} {
		res := runSearch(t, db, q)
		if res.Total != 0 {
			t.Fatalf("injection %q total = %d, want 0", q, res.Total)
		}
	}
}

func TestSearchFreeTextEquals(t *testing.T) {
	db := intelDB(t)
	res := runSearchExact(t, db, "app=ht type=service")
	if res.Total != 0 {
		t.Fatalf("exact attr-only service search total = %d, want 0", res.Total)
	}
}

func TestSearchIntelPagination(t *testing.T) {
	db := intelDB(t)
	parsed, err := ParseQuery("app=ht")
	if err != nil {
		t.Fatal(err)
	}
	parsed.Limit = 1
	res, err := Search(db, parsed)
	if err != nil {
		t.Fatal(err)
	}
	if res.Total != 2 || len(res.Results) != 1 {
		t.Fatalf("pagination wrong: total %d, page %d", res.Total, len(res.Results))
	}
	parsed.Offset = 1
	res2, err := Search(db, parsed)
	if err != nil {
		t.Fatal(err)
	}
	if len(res2.Results) != 1 || res2.Results[0].AssetID == res.Results[0].AssetID {
		t.Fatalf("offset page wrong: %+v", res2.Results)
	}
}
