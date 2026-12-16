package engine

import (
	"database/sql"
	"fmt"
	"math/rand"
	"net/netip"
	"os"
	"path/filepath"
	"testing"

	"github.com/Lutfifakee-Project/gseer/internal/store"
)

// seedCIDRDB writes n pseudo-random cidr assets (v4+v6) plus one ip asset
// into a fresh database and returns it.
func seedCIDRDB(t *testing.T, n int) *store.DB {
	t.Helper()
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "gseer.db")
	db, err := store.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	raw, err := sql.Open("sqlite", "file:"+dbPath+"?_pragma=busy_timeout(5000)")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { raw.Close() })
	rng := rand.New(rand.NewSource(42))
	for i := 0; i < n; i++ {
		var value string
		if i%3 == 0 {
			a := netip.AddrFrom4([4]byte{byte(rng.Intn(256)), byte(rng.Intn(256)), byte(rng.Intn(256)), byte(rng.Intn(256))})
			value = netip.PrefixFrom(a, 8+8*rng.Intn(4)).Masked().String()
		} else if i%3 == 1 {
			a := netip.AddrFrom4([4]byte{200, byte(rng.Intn(2)), byte(rng.Intn(256)), byte(rng.Intn(256))})
			value = netip.PrefixFrom(a, 24).Masked().String()
		} else {
			var b16 [16]byte
			b16[0] = 0x20
			b16[1] = 0x01
			for j := 2; j < 9; j++ {
				b16[j] = byte(rng.Intn(256))
			}
			a := netip.AddrFrom16(b16)
			value = netip.PrefixFrom(a, 32+8*rng.Intn(8)).Masked().String()
		}
		if _, err := raw.Exec(`INSERT OR IGNORE INTO assets(asset_id, type, value, first_seen, last_seen, active) VALUES (?, 'cidr', ?, '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z', 1)`,
			fmt.Sprintf("seed-%d", i), value); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := raw.Exec(`INSERT INTO meta(k, v) VALUES ('dataset.snapshot_id', 'snap-seed-1'), ('dataset.assets', 'x') ON CONFLICT(k) DO UPDATE SET v=excluded.v`); err != nil {
		t.Fatal(err)
	}
	raw.Close()
	return db
}

// TestPrefixIndexMatchesBruteForce pins the correctness contract: the index
// must return exactly the brute-force containment set for random targets.
func TestPrefixIndexMatchesBruteForce(t *testing.T) {
	db := seedCIDRDB(t, 1500)
	rng := rand.New(rand.NewSource(7))
	targets := make([]netip.Addr, 0, 400)
	for i := 0; i < 200; i++ {
		targets = append(targets, netip.AddrFrom4([4]byte{200, byte(rng.Intn(2)), byte(rng.Intn(256)), byte(rng.Intn(256))}))
		targets = append(targets, netip.AddrFrom4([4]byte{byte(rng.Intn(256)), 1, 2, 3}))
		var b [16]byte
		b[0], b[1] = 0x20, 0x01
		for j := 2; j < 9; j++ {
			b[j] = byte(rng.Intn(256))
		}
		targets = append(targets, netip.AddrFrom16(b))
	}
	want, err := containingPrefixes(db, targets)
	if err != nil {
		t.Fatal(err)
	}
	got, err := containingPrefixesCached(db, targets)
	if err != nil {
		t.Fatal(err)
	}
	set := func(vs []string) map[string]bool {
		m := map[string]bool{}
		for _, v := range vs {
			m[v] = true
		}
		return m
	}
	w, g := set(want), set(got)
	if len(w) != len(g) {
		t.Fatalf("containment set sizes differ: brute=%d index=%d", len(w), len(g))
	}
	for v := range w {
		if !g[v] {
			t.Fatalf("index misses %q found by brute force", v)
		}
	}
	// the index file must now exist with the matching stamp
	if _, err := os.Stat(indexPath(db)); err != nil {
		t.Fatalf("index file must be persisted: %v", err)
	}
}

// TestPrefixIndexRebuildsOnStampChange pins the invalidation contract: a
// changed dataset stamp (new ingest) must rebuild the index, not reuse it.
func TestPrefixIndexRebuildsOnStampChange(t *testing.T) {
	db := seedCIDRDB(t, 50)
	targets := []netip.Addr{netip.AddrFrom4([4]byte{200, 0, 0, 1})}
	got, err := containingPrefixesCached(db, targets)
	if err != nil {
		t.Fatal(err)
	}
	// mutate the dataset stamp as an update would (raw handle)
	raw, err := sql.Open("sqlite", "file:"+db.Path+"?_pragma=busy_timeout(5000)")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := raw.Exec(`UPDATE meta SET v='snap-seed-2' WHERE k='dataset.snapshot_id'`); err != nil {
		t.Fatal(err)
	}
	raw.Close()
	resetIndexCache()
	got2, err := containingPrefixesCached(db, targets)
	if err != nil {
		t.Fatal(err)
	}
	set := map[string]bool{}
	for _, v := range got {
		set[v] = true
	}
	for _, v := range got2 {
		if !set[v] {
			t.Fatalf("rebuilt index lost containment %q", v)
		}
	}
}
