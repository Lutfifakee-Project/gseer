package packloader

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Lutfifakee-Project/gseer/internal/testsupport"
)

// TestV1PackStillLoads pins backward compatibility: the v1-schema fixture
// pack opens unchanged through the extended loader.
func TestV1PackStillLoads(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "pack")
	p, err := testsupport.WriteFixturePack(dir, "1.0.0", "snap-v1", []testsupport.Spec{
		{Type: "ip", Value: "192.0.2.1"},
		{Type: "domain", Value: "example.com"},
	})
	if err != nil {
		t.Fatal(err)
	}
	pk, err := Open(p)
	if err != nil {
		t.Fatalf("v1 pack must still load: %v", err)
	}
	defer pk.Close()
	if pk.Schema != SchemaID {
		t.Fatalf("pack schema %q != v1", pk.Schema)
	}
	if pk.Manifest.Counts.Observations != 2 {
		t.Fatalf("counts wrong: %+v", pk.Manifest.Counts)
	}
}

// TestV2FixturePackLoadsAndCrossChecks opens a v2 fixture pack: the by_class
// invariant is mirrored fail-closed (Σ by_class == non-fixture observations,
// per-class counts equal the recomputed ones).
func TestV2FixturePackLoadsAndCrossChecks(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "pack")
	p, err := testsupport.WriteFixturePackV2(dir, "2.0.0", "snap-v2", "6265ac770270cfd2262423554c39a685b432e8dd", []testsupport.Spec{
		{Type: "ip", Value: "192.0.2.1", Kind: "registry", Class: "P-R"},
		{Type: "ip", Value: "192.0.2.2", Kind: "dns", Class: "P-O"},
		{Type: "domain", Value: "example.com", Kind: "probe", Class: "A", ConsentRef: "owner-authz-record-1", BudgetID: "budget-run-7"},
	})
	if err != nil {
		t.Fatal(err)
	}
	// probe sources are not registry URL sources; the fixture writer keeps
	// URL empty for them, matching record.Validate
	pk, err := Open(p)
	if err != nil {
		t.Fatalf("v2 pack must load: %v", err)
	}
	defer pk.Close()
	if pk.Schema != SchemaIDV2 {
		t.Fatalf("pack schema %q != v2", pk.Schema)
	}
	if pk.Manifest.Counts.ByClass["P-R"] != 1 || pk.Manifest.Counts.ByClass["P-O"] != 1 || pk.Manifest.Counts.ByClass["A"] != 1 {
		t.Fatalf("by_class wrong: %+v", pk.Manifest.Counts.ByClass)
	}
	if pk.Manifest.Producer == nil || pk.Manifest.Producer.Commit != "6265ac770270cfd2262423554c39a685b432e8dd" {
		t.Fatalf("producer block lost: %+v", pk.Manifest.Producer)
	}
}

// rewriteManifest mutates the fixture pack manifest with the given map and
// re-signs SHA256SUMS (for negative tests).
func rewriteManifest(t *testing.T, packDir string, mutate func(m map[string]any)) {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(packDir, "manifest.json"))
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	mutate(m)
	nb, _ := json.MarshalIndent(m, "", "  ")
	if err := os.WriteFile(filepath.Join(packDir, "manifest.json"), append(nb, '\n'), 0o644); err != nil {
		t.Fatal(err)
	}
	resignSHA256SUMS(t, packDir)
}

// mutateObservationsForKind rewrites only the records whose source.kind
// matches, then fixes the manifest file table for the new bytes.
func mutateObservationsForKind(t *testing.T, m map[string]any, kind string, fn func(o map[string]any)) {
	t.Helper()
	packDir := manifestDir(t, m)
	b, err := os.ReadFile(filepath.Join(packDir, "observations.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, line := range strings.Split(strings.TrimSpace(string(b)), "\n") {
		var o map[string]any
		if err := json.Unmarshal([]byte(line), &o); err != nil {
			t.Fatal(err)
		}
		if o["source"].(map[string]any)["kind"] == kind {
			fn(o)
		}
		nb, _ := json.Marshal(o)
		out = append(out, string(nb))
	}
	nb := []byte(strings.Join(out, "\n") + "\n")
	if err := os.WriteFile(filepath.Join(packDir, "observations.jsonl"), nb, 0o644); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(nb)
	files := m["files"].(map[string]any)
	fe := files["observations.jsonl"].(map[string]any)
	fe["sha256"] = hex.EncodeToString(sum[:])
	fe["size"] = float64(len(nb))
}

func manifestDir(t *testing.T, m map[string]any) string {
	t.Helper()
	snap, _ := m["snapshot_id"].(string)
	if snap == "" {
		t.Fatal("manifest lacks snapshot_id")
	}
	// locate the pack dir by walking up from cwd is fragile; the caller
	// packs live in a fixed temp layout, so re-find via the pack cache
	if cached := lastPackDir; cached != "" {
		return cached
	}
	t.Fatal("pack dir not registered")
	return ""
}

// lastPackDir remembers the pack dir created by v2PackForTamper so the
// manifest-level mutators can find the files.
var lastPackDir string

func resignSHA256SUMS(t *testing.T, packDir string) {
	t.Helper()
	lines := []string{}
	for _, name := range []string{"assets.jsonl", "manifest.json", "observations.jsonl"} {
		b, err := os.ReadFile(filepath.Join(packDir, name))
		if err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256(b)
		lines = append(lines, hex.EncodeToString(sum[:])+"  "+name)
	}
	if err := os.WriteFile(filepath.Join(packDir, "SHA256SUMS"), []byte(strings.Join(lines, "\n")+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
}

func v2PackForTamper(t *testing.T) (packDir string) {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "pack")
	p, err := testsupport.WriteFixturePackV2(dir, "2.0.0", "snap-v2-neg", "6265ac770270cfd2262423554c39a685b432e8dd", []testsupport.Spec{
		{Type: "ip", Value: "192.0.2.1", Kind: "registry", Class: "P-R"},
		{Type: "ip", Value: "192.0.2.2", Kind: "dns", Class: "P-O"},
		{Type: "domain", Value: "example.com", Kind: "probe", Class: "A", ConsentRef: "owner-authz-record-1", BudgetID: "budget-run-7"},
	})
	if err != nil {
		t.Fatal(err)
	}
	lastPackDir = p
	return p
}

// TestV2ClassNegatives pins the four fail-closed class rules on the loader:
// A without consent, consent outside A, class/kind inconsistency, fixture
// with class.
func TestV2ClassNegatives(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(m map[string]any)
		want   string
	}{
		{
			name: "class A without consent_ref",
			mutate: func(m map[string]any) {
				// the probe record legitimately carries class A + consent;
				// removing the consent must fail closed
				mutateObservationsForKind(t, m, "probe", func(o map[string]any) {
					delete(o["source"].(map[string]any), "consent_ref")
				})
			},
			want: "consent_ref",
		},
		{
			name: "consent_ref outside class A",
			mutate: func(m map[string]any) {
				mutateObservationsForKind(t, m, "dns", func(o map[string]any) {
					o["source"].(map[string]any)["consent_ref"] = "accidental"
				})
			},
			want: "must be absent",
		},
		{
			name: "class/kind inconsistent",
			mutate: func(m map[string]any) {
				mutateObservationsForKind(t, m, "registry", func(o map[string]any) {
					o["source"].(map[string]any)["class"] = "P-O" // kind=registry derives P-R
				})
			},
			want: "inconsistent",
		},
		{
			name: "unknown class",
			mutate: func(m map[string]any) {
				mutateObservationsForKind(t, m, "registry", func(o map[string]any) {
					o["source"].(map[string]any)["class"] = "X"
				})
			},
			want: "invalid",
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			dir := v2PackForTamper(t)
			rewriteManifest(t, dir, c.mutate)
			_, err := Open(dir)
			if err == nil {
				t.Fatalf("%s must be rejected", c.name)
			}
			if !strings.Contains(err.Error(), c.want) {
				t.Fatalf("%s: error %q must mention %q", c.name, err.Error(), c.want)
			}
		})
	}
}

// TestV4ManifestRejected pins the loud ≥v4 rejection ("need a newer gseer").
// v3 manifests are accepted since P2-1 (entitlement block) — see
// packloader_v3_test.go.
func TestV4ManifestRejected(t *testing.T) {
	dir := v2PackForTamper(t)
	rewriteManifest(t, dir, func(m map[string]any) {
		m["schema"] = "gseer.dataset-manifest/v4"
	})
	_, err := Open(dir)
	if err == nil {
		t.Fatal("v4 manifest must be rejected")
	}
	if !strings.Contains(err.Error(), "newer gseer") {
		t.Fatalf("v4 rejection must say a newer gseer is needed: %v", err)
	}
}

// TestV2ByClassMismatchRejected pins the by_class cross-check: a tampered
// manifest whose Σ by_class disagrees with the contents must fail closed.
func TestV2ByClassMismatchRejected(t *testing.T) {
	dir := v2PackForTamper(t)
	rewriteManifest(t, dir, func(m map[string]any) {
		counts := m["counts"].(map[string]any)
		counts["by_class"] = map[string]any{"P-R": 5, "P-O": 0}
	})
	_, err := Open(dir)
	if err == nil {
		t.Fatal("by_class mismatch must be rejected")
	}
	if !strings.Contains(err.Error(), "by_class inconsistent") {
		t.Fatalf("by_class cross-check failed to fire: %v", err)
	}
}
