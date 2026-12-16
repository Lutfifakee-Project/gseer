// Package testsupport builds small, fully verified fixture packs for tests.
// All fixture records are synthetic and labeled source kind "fixture" /
// source name "FIXTURE-test": they are never production data.
package testsupport

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// Observation is a minimal fixture observation. The v2 source fields are
// optional; v1 fixture packs simply leave them empty.
type Observation struct {
	AssetID    string `json:"asset_id"`
	Type       string `json:"type"`
	Value      string `json:"value"`
	ObservedAt string `json:"observed_at"`
	Source     struct {
		Kind       string `json:"kind"`
		Name       string `json:"name"`
		FetchedAt  string `json:"fetched_at"`
		Ref        string `json:"ref"`
		License    string `json:"license"`
		Class      string `json:"class,omitempty"`
		ConsentRef string `json:"consent_ref,omitempty"`
		BudgetID   string `json:"budget_id,omitempty"`
	} `json:"source"`
	Attrs map[string]any `json:"attrs,omitempty"`
}

func assetID(typ, identity string) string {
	h := sha256.Sum256([]byte(typ + "\x1f" + identity))
	return hex.EncodeToString(h[:])[:32]
}

func identity(typ, value string, attrs map[string]any) string {
	if typ == "service" {
		proto, _ := attrs["protocol"].(string)
		port, _ := attrs["port"].(int)
		return fmt.Sprintf("%s/%d/%s", proto, port, value)
	}
	return value
}

// Spec is one fixture asset.
type Spec struct {
	Type  string
	Value string
	Attrs map[string]any
	// Obs list of observed_at timestamps; empty = single default
	Obs []string
	// Kind overrides the source kind (default "fixture"). A non-fixture
	// kind requires Class (v2 fail-closed rule).
	Kind string
	// Class/ConsentRef/BudgetID are the v2 source fields.
	Class      string
	ConsentRef string
	BudgetID   string
}

func obsFrom(spec Spec) []Observation {
	times := spec.Obs
	if len(times) == 0 {
		times = []string{"2026-12-01T10:00:00Z"}
	}
	kind := spec.Kind
	if kind == "" {
		kind = "fixture"
	}
	out := make([]Observation, 0, len(times))
	for i, at := range times {
		o := Observation{
			AssetID:    assetID(spec.Type, identity(spec.Type, spec.Value, spec.Attrs)),
			Type:       spec.Type,
			Value:      spec.Value,
			ObservedAt: at,
		}
		o.Source.Kind = kind
		o.Source.Name = "FIXTURE-test"
		o.Source.FetchedAt = at
		o.Source.Ref = fmt.Sprintf("fixture %s #%d", spec.Value, i+1)
		o.Source.License = "Fixture (synthetic, not production data)"
		o.Source.Class = spec.Class
		o.Source.ConsentRef = spec.ConsentRef
		o.Source.BudgetID = spec.BudgetID
		o.Attrs = spec.Attrs
		out = append(out, o)
	}
	return out
}

// WriteFixturePack writes a complete, verified v1-schema pack directory with
// the given specs and returns the pack path. datasetVersion and snapshotID
// are baked into the manifest.
func WriteFixturePack(dir string, datasetVersion, snapshotID string, specs []Spec) (string, error) {
	return writeFixturePack(dir, datasetVersion, snapshotID, "", false, specs)
}

// WriteFixturePackV2 writes a v2-schema fixture pack: the manifest carries
// schema gseer.dataset-manifest/v2, the producer block (commit as given) and
// the by_class counts computed from the non-fixture specs. Non-fixture specs
// must carry an explicit Class (fail-closed producer rule).
func WriteFixturePackV2(dir string, datasetVersion, snapshotID, producerCommit string, specs []Spec) (string, error) {
	for _, s := range specs {
		if s.Kind != "" && s.Kind != "fixture" && s.Class == "" {
			return "", fmt.Errorf("fixture spec %s %q: non-fixture kind %q requires Class (fail-closed)", s.Type, s.Value, s.Kind)
		}
	}
	return writeFixturePack(dir, datasetVersion, snapshotID, producerCommit, true, specs)
}

// assetAgg accumulates one asset across its observations.
type assetAgg struct {
	assetID, typ, value string
	first, last         string
	sources             []string
	attrs               map[string]any
}

// assetRow is the assets.jsonl projection of one aggregated asset.
type assetRow struct {
	AssetID          string         `json:"asset_id"`
	Type             string         `json:"type"`
	Value            string         `json:"value"`
	FirstSeen        string         `json:"first_seen"`
	LastSeen         string         `json:"last_seen"`
	ObservationCount int            `json:"observation_count"`
	Active           bool           `json:"active"`
	Sources          []string       `json:"sources"`
	LatestAttrs      map[string]any `json:"latest_attrs,omitempty"`
}

func writeFixturePack(dir string, datasetVersion, snapshotID, producerCommit string, schemaV2 bool, specs []Spec) (string, error) {
	obs, m := aggregateFixtureObs(specs)
	newest := "0000"
	for _, o := range obs {
		if o.ObservedAt > newest {
			newest = o.ObservedAt
		}
	}
	assets, active := buildAssetRows(obs, m, newest)
	sort.Slice(assets, func(i, j int) bool { return assets[i].AssetID < assets[j].AssetID })

	if err := os.MkdirAll(dir, 0o750); err != nil {
		return "", err
	}
	writeJSONL := func(name string, items any) error {
		var lines []string
		switch v := items.(type) {
		case []Observation:
			for i := range v {
				lb, err := json.Marshal(v[i])
				if err != nil {
					return err
				}
				lines = append(lines, string(lb))
			}
		case []assetRow:
			for i := range v {
				lb, err := json.Marshal(v[i])
				if err != nil {
					return err
				}
				lines = append(lines, string(lb))
			}
		}
		// #nosec G306 -- test-only fixture writer; files are read back by
		// tests running as the same user.
		return os.WriteFile(filepath.Join(dir, name), []byte(strings.Join(lines, "\n")+"\n"), 0o600)
	}
	if err := writeJSONL("observations.jsonl", obs); err != nil {
		return "", err
	}
	if err := writeJSONL("assets.jsonl", assets); err != nil {
		return "", err
	}

	files, err := hashFixtureFiles(dir)
	if err != nil {
		return "", err
	}
	manifest := map[string]any{
		"schema":          "gseer.dataset-manifest/v1",
		"dataset_version": datasetVersion,
		"snapshot_id":     snapshotID,
		"created_at":      "2026-12-06T00:00:00Z",
		"tool":            map[string]string{"name": "gseer-dataset-testsupport", "version": "test", "commit": "fixture"},
		"counts": map[string]any{
			"assets":          len(assets),
			"observations":    len(obs),
			"active_assets":   active,
			"inactive_assets": len(assets) - active,
			"by_type":         map[string]int{},
			"by_source":       map[string]int{},
			"by_country":      map[string]int{},
		},
		"freshness": map[string]string{
			"snapshot_started_at":  "2026-12-01T09:59:00Z",
			"snapshot_finished_at": "2026-12-01T10:01:00Z",
			"run_observed_at":      newest,
			"oldest_observation":   oldest(obs),
			"newest_observation":   newest,
		},
		"files":            files,
		"retention_policy": "fixture pack (test only)",
		"license_notice":   "fixture data",
	}
	if schemaV2 {
		manifest["schema"] = "gseer.dataset-manifest/v2"
		manifest["producer"] = map[string]any{
			"commit": producerCommit,
			"build_info": map[string]any{
				"go_version":   "go1.27.4-test",
				"vcs_revision": producerCommit,
				"vcs_modified": false,
			},
		}
		// by_class: per-record counts over non-fixture observations (D-2)
		byClass := map[string]int{}
		for _, o := range obs {
			if o.Source.Kind == "fixture" {
				continue
			}
			c := o.Source.Class
			if c == "" {
				c = classOfKind(o.Source.Kind)
			}
			byClass[c]++
		}
		manifest["counts"].(map[string]any)["by_class"] = byClass
	}
	mb, _ := json.MarshalIndent(manifest, "", "  ")
	// #nosec G306 -- test-only fixture writer; same-user reads.
	if err := os.WriteFile(filepath.Join(dir, "manifest.json"), append(mb, '\n'), 0o600); err != nil {
		return "", err
	}
	if err := writeSHA256SUMS(dir); err != nil {
		return "", err
	}
	return dir, nil
}

// aggregateFixtureObs expands every spec into observations and aggregates the
// asset projection (first/last seen, source list, attrs).
func aggregateFixtureObs(specs []Spec) ([]Observation, map[string]*assetAgg) {
	var obs []Observation
	m := map[string]*assetAgg{}
	for _, s := range specs {
		for _, o := range obsFrom(s) {
			obs = append(obs, o)
			a, ok := m[o.AssetID]
			if !ok {
				a = &assetAgg{assetID: o.AssetID, typ: o.Type, value: o.Value, first: o.ObservedAt, last: o.ObservedAt, attrs: s.Attrs}
				m[o.AssetID] = a
			}
			if o.ObservedAt < a.first {
				a.first = o.ObservedAt
			}
			if o.ObservedAt >= a.last {
				a.last = o.ObservedAt
			}
			if !contains(a.sources, o.Source.Name) {
				a.sources = append(a.sources, o.Source.Name)
			}
		}
	}
	return obs, m
}

// buildAssetRows projects the aggregated assets into assets.jsonl rows and
// counts the active (newest-observation) assets.
func buildAssetRows(obs []Observation, m map[string]*assetAgg, newest string) ([]assetRow, int) {
	assets := make([]assetRow, 0, len(m))
	active := 0
	for _, a := range m {
		assets = append(assets, assetRow{
			AssetID: a.assetID, Type: a.typ, Value: a.value,
			FirstSeen: a.first, LastSeen: a.last,
			ObservationCount: countObs(obs, a.assetID),
			Active:           a.last == newest,
			Sources:          a.sources, LatestAttrs: a.attrs,
		})
		if a.last == newest {
			active++
		}
	}
	return assets, active
}

// writeSHA256SUMS hashes the finished fixture files into SHA256SUMS.
func writeSHA256SUMS(dir string) error {
	// SHA256SUMS: manifest + data files
	var lines []string
	names := []string{"assets.jsonl", "manifest.json", "observations.jsonl"}
	sort.Strings(names)
	for _, name := range names {
		// #nosec G304 -- name is from the hard-coded fixture file list; see
		// the G703 triage in writeFixturePack.
		b, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			return err
		}
		sum := sha256.Sum256(b)
		lines = append(lines, hex.EncodeToString(sum[:])+"  "+name)
	}
	// G703 triage (security): test-only fixture writer. dir is supplied by
	// tests (typically t.TempDir()); every write is filepath.Join(dir,
	// fixedName) with a hard-coded file name, so no user- or archive-
	// controlled name is ever embedded. This package is compiled into test
	// binaries, not the production gseer command.
	// #nosec G306 -- test-only fixture writer; same-user reads.

	if err := os.WriteFile(filepath.Join(dir, "SHA256SUMS"), []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil { // #nosec G703 -- see the triage comment above
		return err
	}
	return nil
}

// fixtureFileInfo mirrors the manifest files entry for a fixture artifact.
type fixtureFileInfo struct {
	SHA256  string `json:"sha256"`
	Size    int64  `json:"size"`
	Records int64  `json:"records,omitempty"`
}

// hashFixtureFiles hashes the written fixture data files (name, sha256,
// size, newline count) for the manifest files block.
func hashFixtureFiles(dir string) (map[string]fixtureFileInfo, error) {
	files := map[string]fixtureFileInfo{}
	for _, name := range []string{"observations.jsonl", "assets.jsonl"} {
		// #nosec G304 -- name is from the hard-coded fixture file list; see
		// the G703 triage in writeFixturePack.
		b, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			return nil, err
		}
		sum := sha256.Sum256(b)
		rec := int64(0)
		for _, c := range b {
			if c == '\n' {
				rec++
			}
		}
		files[name] = fixtureFileInfo{hex.EncodeToString(sum[:]), int64(len(b)), rec}
	}
	return files, nil
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

// classOfKind mirrors the producer's v1 kind→class mapping ("" = fixture
// and reserved kinds, which must carry an explicit Class).
func classOfKind(kind string) string {
	switch kind {
	case "registry", "zonefile":
		return "P-R"
	case "dns", "derived":
		return "P-O"
	}
	return ""
}

func countObs(obs []Observation, id string) int {
	n := 0
	for _, o := range obs {
		if o.AssetID == id {
			n++
		}
	}
	return n
}

func oldest(obs []Observation) string {
	best := ""
	for _, o := range obs {
		if best == "" || o.ObservedAt < best {
			best = o.ObservedAt
		}
	}
	return best
}
