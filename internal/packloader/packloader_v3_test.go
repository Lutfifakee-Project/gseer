package packloader

import (
	"strings"
	"testing"
)

// v3 sources block for the v2PackForTamper fixture pack: one fixture source
// (FIXTURE-test) contributing 3 observations, pack-eligible.
func v3SourcesJSON(overrides map[string]any) map[string]any {
	e := map[string]any{
		"name":              "FIXTURE-test",
		"kind":              "fixture",
		"license":           "Fixture (synthetic test data; not production data)",
		"redistribution":    "allowed",
		"evidence":          "fixture://FIXTURE-test",
		"pack_observations": 3,
		"excluded":          false,
	}
	for k, v := range overrides {
		e[k] = v
	}
	return map[string]any{
		"schema":  "gseer.dataset-manifest/v3",
		"sources": []any{e},
	}
}

// TestV3InternalPackAccepted pins the internal distribution marker: an
// explicitly marked internal pack carries internal-only source records with
// real counts; the same content without the marker is rejected (covered by
// the negative table).
func TestV3InternalPackAccepted(t *testing.T) {
	dir := v2PackForTamper(t)
	rewriteManifest(t, dir, func(m map[string]any) {
		for k, v := range v3SourcesJSON(nil) {
			m[k] = v
		}
		e := m["sources"].([]any)[0].(map[string]any)
		e["kind"] = "asn-delegated"
		e["redistribution"] = "internal-only"
		e["excluded"] = true
		e["pack_observations"] = 3
		m["distribution"] = "internal"
	})
	p, err := Open(dir)
	if err != nil {
		t.Fatalf("marked internal pack must be accepted: %v", err)
	}
	defer p.Close()
	if p.Manifest.Distribution != "internal" {
		t.Fatalf("distribution marker: %q", p.Manifest.Distribution)
	}
}

// TestV3PackAccepted pins the P2-1 flip: a well-formed v3 pack (entitlement
// block present, every observation source declared, counts consistent)
// opens cleanly. Q-13: old v2 packs still load (covered by the v2 suite).
func TestV3PackAccepted(t *testing.T) {
	dir := v2PackForTamper(t)
	rewriteManifest(t, dir, func(m map[string]any) {
		for k, v := range v3SourcesJSON(nil) {
			m[k] = v
		}
	})
	p, err := Open(dir)
	if err != nil {
		t.Fatalf("v3 pack must be accepted: %v", err)
	}
	defer p.Close()
	if p.Schema != SchemaIDV3 {
		t.Fatalf("schema: %s", p.Schema)
	}
	if len(p.Manifest.Sources) != 1 || p.Manifest.Sources[0].Name != "FIXTURE-test" {
		t.Fatalf("sources block: %+v", p.Manifest.Sources)
	}
}

func TestV3PackNegatives(t *testing.T) {
	cases := []struct {
		name    string
		entries func() []any
		want    string
	}{
		{
			name: "missing sources block",
			entries: func() []any {
				return nil
			},
			want: "no sources block",
		},
		{
			name: "undeclared observation source",
			entries: func() []any {
				e := v3SourcesJSON(nil)["sources"].([]any)[0].(map[string]any)
				e["name"] = "someone-else"
				return []any{e}
			},
			want: "not declared",
		},
		{
			name: "pack observation count mismatch",
			entries: func() []any {
				e := v3SourcesJSON(nil)["sources"].([]any)[0].(map[string]any)
				e["pack_observations"] = 2
				return []any{e}
			},
			want: "pack_observations",
		},
		{
			name: "allowed but excluded",
			entries: func() []any {
				e := v3SourcesJSON(nil)["sources"].([]any)[0].(map[string]any)
				e["excluded"] = true
				return []any{e}
			},
			want: "allowed but marked excluded",
		},
		{
			name: "internal-only with observations present",
			entries: func() []any {
				e := v3SourcesJSON(nil)["sources"].([]any)[0].(map[string]any)
				e["redistribution"] = "internal-only"
				e["excluded"] = true
				return []any{e}
			},
			want: "internal-only must be excluded with zero pack observations",
		},
		{
			name: "unknown redistribution",
			entries: func() []any {
				e := v3SourcesJSON(nil)["sources"].([]any)[0].(map[string]any)
				e["redistribution"] = "maybe"
				return []any{e}
			},
			want: "unknown redistribution",
		},
		{
			name: "real source without evidence",
			entries: func() []any {
				e := v3SourcesJSON(nil)["sources"].([]any)[0].(map[string]any)
				e["kind"] = "registry"
				e["evidence"] = ""
				return []any{e}
			},
			want: "lacks name/license/evidence",
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			dir := v2PackForTamper(t)
			rewriteManifest(t, dir, func(m map[string]any) {
				s := v3SourcesJSON(nil)
				if c.entries != nil {
					if entries := c.entries(); entries != nil {
						s["sources"] = entries
					} else {
						delete(s, "sources")
					}
				}
				for k, v := range s {
					m[k] = v
				}
			})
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
