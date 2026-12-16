// Package packloader implements the gseer.dataset pack contract on the
// consumer side: open a pack (directory or .tar.gz), verify its integrity
// end to end and stream validated observation/asset records. v1 packs load
// forever; v2 packs (manifest schema v2 + per-record source class) are
// accepted with the class rules mirrored fail-closed from the producer; v3
// packs additionally carry the per-source entitlement block and are
// accepted with their own fail-closed checks (every observation source must
// be declared); anything beyond v3 is rejected loudly.
package packloader

import (
	"archive/tar"
	"bufio"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
)

// Schema identifiers of the pack manifest contract this loader accepts.
const (
	SchemaID   = "gseer.dataset-manifest/v1"
	SchemaIDV2 = "gseer.dataset-manifest/v2"
	SchemaIDV3 = "gseer.dataset-manifest/v3"
	RecordIDV1 = "gseer.dataset/asset/v1"
	RecordIDV2 = "gseer.dataset/asset/v2"
)

// MaxFileBytes caps any single file we will read from a pack (2 GiB).
// Sized above the largest legitimate pack entry seen in the wild
// (internal pack v1.1.0: observations.jsonl ~1.27 GiB, assets.jsonl
// ~0.62 GiB) while still refusing decompression-bomb entries fail-closed
// (S2-16). Extraction streams to a real file on disk, so the cap bounds
// disk use, not memory.
const MaxFileBytes = 2 << 30

// MaxRecords caps the records a pack may contain.
const MaxRecords = 5_000_000

// FileEntry mirrors the manifest file table.
type FileEntry struct {
	SHA256  string `json:"sha256"`
	Size    int64  `json:"size"`
	Records int64  `json:"records,omitempty"`
}

// Counts mirrors the manifest counts block. ByClass is the v2 addition
// (per-record counts by source class).
type Counts struct {
	Assets          int            `json:"assets"`
	Observations    int            `json:"observations"`
	ActiveAssets    int            `json:"active_assets"`
	InactiveAssets  int            `json:"inactive_assets"`
	NewObservations int            `json:"new_observations_in_snapshot"`
	ByType          map[string]int `json:"by_type"`
	BySource        map[string]int `json:"by_source"`
	ByCountry       map[string]int `json:"by_country"`
	ByClass         map[string]int `json:"by_class,omitempty"`
}

// Freshness mirrors the manifest freshness block.
type Freshness struct {
	SnapshotStartedAt  string `json:"snapshot_started_at"`
	SnapshotFinishedAt string `json:"snapshot_finished_at"`
	RunObservedAt      string `json:"run_observed_at"`
	OldestObservation  string `json:"oldest_observation"`
	NewestObservation  string `json:"newest_observation"`
}

// SourceEntry mirrors the v3 manifest per-source entitlement block.
type SourceEntry struct {
	Name             string `json:"name"`
	Kind             string `json:"kind"`
	Class            string `json:"class,omitempty"`
	URL              string `json:"url,omitempty"`
	License          string `json:"license"`
	Redistribution   string `json:"redistribution"`
	Attribution      string `json:"attribution,omitempty"`
	Evidence         string `json:"evidence"`
	ContentSHA       string `json:"content_sha256,omitempty"`
	FetchedAt        string `json:"fetched_at,omitempty"`
	PackObservations int    `json:"pack_observations"`
	Excluded         bool   `json:"excluded"`
}

// Manifest mirrors the producer manifest. Producer is the v2 addition;
// Sources is the v3 addition (per-source entitlement block).
type Manifest struct {
	Schema             string `json:"schema"`
	DatasetVersion     string `json:"dataset_version"`
	SnapshotID         string `json:"snapshot_id"`
	PreviousSnapshotID string `json:"previous_snapshot_id,omitempty"`
	CreatedAt          string `json:"created_at"`
	Tool               struct {
		Name    string `json:"name"`
		Version string `json:"version"`
		Commit  string `json:"commit"`
	} `json:"tool"`
	Producer *struct {
		Commit string `json:"commit"`
	} `json:"producer,omitempty"`
	Counts          Counts               `json:"counts"`
	Freshness       Freshness            `json:"freshness"`
	Files           map[string]FileEntry `json:"files"`
	RetentionPolicy string               `json:"retention_policy"`
	LicenseNotice   string               `json:"license_notice"`
	Sources         []SourceEntry        `json:"sources,omitempty"`
	// Distribution mirrors the producer marker (v3.1 additive): "internal"
	// packs carry internal-only source records by explicit construction and
	// must never be published.
	Distribution string `json:"distribution,omitempty"`
}

// Observation mirrors one asset observation record (validated stream).
// The v2 source fields (Class, ConsentRef, BudgetID) are optional: v1
// records simply lack them, and the class rules are mirrored fail-closed
// from the producer.
type Observation struct {
	AssetID    string `json:"asset_id"`
	Type       string `json:"type"`
	Value      string `json:"value"`
	ObservedAt string `json:"observed_at"`
	Source     struct {
		Kind       string `json:"kind"`
		Name       string `json:"name"`
		URL        string `json:"url,omitempty"`
		FetchedAt  string `json:"fetched_at"`
		Ref        string `json:"ref"`
		License    string `json:"license"`
		Class      string `json:"class,omitempty"`
		ConsentRef string `json:"consent_ref,omitempty"`
		BudgetID   string `json:"budget_id,omitempty"`
	} `json:"source"`
	Attrs map[string]any `json:"attrs,omitempty"`
	Geo   *struct {
		Country string `json:"country"`
	} `json:"geo,omitempty"`
}

// Asset mirrors one projected asset row.
type Asset struct {
	AssetID          string         `json:"asset_id"`
	Type             string         `json:"type"`
	Value            string         `json:"value"`
	FirstSeen        string         `json:"first_seen"`
	LastSeen         string         `json:"last_seen"`
	ObservationCount int            `json:"observation_count"`
	Active           bool           `json:"active"`
	Sources          []string       `json:"sources"`
	Country          string         `json:"country,omitempty"`
	LatestAttrs      map[string]any `json:"latest_attrs,omitempty"`
}

// Pack is an opened, verified pack. Dir points at the extracted/ready files.
// Schema carries the accepted manifest schema id (v1 or v2).
type Pack struct {
	Dir      string
	Manifest Manifest
	Schema   string // "gseer.dataset-manifest/v1" or "/v2"
	TempDir  string // non-empty when the pack was extracted from an archive
}

// Close removes any temporary extraction directory.
func (p *Pack) Close() {
	if p.TempDir != "" {
		_ = os.RemoveAll(p.TempDir)
	}
}

var (
	reAssetID   = regexp.MustCompile(`^[0-9a-f]{32}$`)
	reCountry   = regexp.MustCompile(`^[A-Z]{2}$`)
	reAttrKey   = regexp.MustCompile(`^[a-z0-9_]{1,32}$`)
	reLabelCore = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)
)

var assetTypes = map[string]bool{"ip": true, "cidr": true, "domain": true, "service": true}
var sourceKinds = map[string]bool{
	"registry": true, "zonefile": true, "dns": true, "derived": true, "fixture": true,
	// reserved v2 kinds: enum defined in Phase 1, no collector emits them yet
	"asn-delegated": true, "bgp-origin": true, "ct-log": true,
	"pdns": true, "feed": true, "probe": true,
}

var sourceClasses = map[string]bool{"P-R": true, "P-O": true, "A": true}

// classRequiredForKind mirrors the producer rule: reserved v2 kinds cannot
// be classified by derivation and demand an explicit class (fail-closed).
func classRequiredForKind(kind string) bool {
	switch kind {
	case "asn-delegated", "bgp-origin", "ct-log", "pdns", "feed", "probe":
		return true
	}
	return false
}

// ClassOfKind mirrors the producer's v1 kind→class mapping
// (registry/zonefile → P-R, dns/derived → P-O; "" = not derivable).
func ClassOfKind(kind string) string {
	switch kind {
	case "registry", "zonefile":
		return "P-R"
	case "dns", "derived":
		return "P-O"
	}
	return ""
}

// validateClass mirrors the producer class/consent contract fail-closed:
// empty class only for v1 shapes and fixtures; a present class must be a
// valid class consistent with the kind; consent_ref exactly for class A.
func validateClass(kind, class, consentRef string) error {
	if class == "" {
		if classRequiredForKind(kind) {
			return fmt.Errorf("source kind %q requires class (fail-closed: class not derivable)", kind)
		}
		return nil
	}
	if !sourceClasses[class] {
		return fmt.Errorf("source class %q invalid", class)
	}
	if kind == "fixture" {
		return fmt.Errorf("fixture records carry no source class")
	}
	if d := ClassOfKind(kind); d != "" && d != class {
		return fmt.Errorf("source class %q inconsistent with kind %q", class, kind)
	}
	if class == "A" {
		if strings.TrimSpace(consentRef) == "" {
			return fmt.Errorf("class A requires consent_ref")
		}
	} else if consentRef != "" {
		return fmt.Errorf("consent_ref must be absent for class %q", class)
	}
	return nil
}

// Open resolves source (dir or archive path or URL downloaded by the caller)
// and verifies it fully. The returned Pack must be Close()d.
func Open(source string) (*Pack, error) {
	fi, err := os.Stat(source)
	if err != nil {
		return nil, err
	}
	if fi.IsDir() {
		return openDir(source)
	}
	if strings.HasSuffix(strings.ToLower(source), ".tar.gz") ||
		strings.HasSuffix(strings.ToLower(source), ".tgz") {
		tmp, err := os.MkdirTemp("", "gseer-pack-")
		if err != nil {
			return nil, err
		}
		if err := extractArchive(source, tmp); err != nil {
			_ = os.RemoveAll(tmp)
			return nil, err
		}
		p, err := openDir(tmp)
		if err != nil {
			_ = os.RemoveAll(tmp)
			return nil, err
		}
		p.TempDir = tmp
		return p, nil
	}
	return nil, fmt.Errorf("unsupported pack source %q (directory or .tar.gz expected)", source)
}

func openDir(dir string) (*Pack, error) {
	mp := filepath.Join(dir, "manifest.json")
	// #nosec G304 -- mp is manifest.json inside the pack directory passed on
	// the command line / config; contents are strictly parsed, never executed.
	b, err := os.ReadFile(mp)
	if err != nil {
		return nil, fmt.Errorf("read manifest: %v", err)
	}
	var m Manifest
	if err := json.Unmarshal(b, &m); err != nil {
		return nil, fmt.Errorf("parse manifest: %v", err)
	}
	switch m.Schema {
	case SchemaID, SchemaIDV2, SchemaIDV3:
		// v1 packs load forever; v2 packs accepted (class rules mirrored
		// fail-closed); v3 packs accepted with the entitlement block
		// validated fail-closed below; anything beyond v3 is rejected
		// loudly: it needs a newer gseer.
	default:
		return nil, fmt.Errorf("manifest schema %q unsupported — need a newer gseer for packs beyond %q", m.Schema, SchemaIDV3)
	}
	// v3 entitlement block validation (fail-closed): well-formed entries,
	// unique names, redistribution consistency.
	if m.Schema == SchemaIDV3 {
		if err := validateV3Sources(&m); err != nil {
			return nil, err
		}
	}
	if m.DatasetVersion == "" || m.SnapshotID == "" {
		return nil, fmt.Errorf("manifest lacks dataset_version or snapshot_id")
	}
	if len(m.Files) == 0 {
		return nil, fmt.Errorf("manifest lists no files")
	}
	// SHA256SUMS cross-check
	if err := verifyPackFiles(dir, &m); err != nil {
		return nil, err
	}
	p := &Pack{Dir: dir, Manifest: m, Schema: m.Schema}
	if err := p.validateRecordsStreaming(); err != nil {
		p.Close()
		return nil, err
	}
	return p, nil
}

// validateV3Sources checks the v3 entitlement block fail-closed: well-formed
// entries, unique names, redistribution consistency with the distribution
// marker.
func validateV3Sources(m *Manifest) error {
	if len(m.Sources) == 0 {
		return fmt.Errorf("v3 manifest carries no sources block")
	}
	declaredSources := map[string]bool{}
	for i := range m.Sources {
		e := &m.Sources[i]
		if e.Name == "" || e.License == "" || (e.Evidence == "" && e.Kind != "fixture") {
			return fmt.Errorf("sources entry %d lacks name/license/evidence", i)
		}
		if declaredSources[e.Name] {
			return fmt.Errorf("sources entry %q declared twice", e.Name)
		}
		declaredSources[e.Name] = true
		switch e.Redistribution {
		case "allowed":
			if e.Excluded {
				return fmt.Errorf("sources entry %q: redistribution allowed but marked excluded", e.Name)
			}
		case "internal-only":
			if m.Distribution == "internal" {
				// the owner's own full pack: internal-only records present
				// by explicit construction
				if !e.Excluded || e.PackObservations <= 0 {
					return fmt.Errorf("sources entry %q: internal distribution must carry excluded entries with observations", e.Name)
				}
			} else if !e.Excluded || e.PackObservations != 0 {
				return fmt.Errorf("sources entry %q: internal-only must be excluded with zero pack observations", e.Name)
			}
		default:
			return fmt.Errorf("sources entry %q: unknown redistribution %q", e.Name, e.Redistribution)
		}
	}
	return nil
}

// verifyPackFiles checks every manifest-listed pack file (size, sha256,
// SHA256SUMS cross-check) and that SHA256SUMS references no unknown files.
func verifyPackFiles(dir string, m *Manifest) error {
	sums, err := readSHA256SUMS(filepath.Join(dir, "SHA256SUMS"))
	if err != nil {
		return err
	}
	for name, fe := range m.Files {
		p := filepath.Join(dir, name)
		// #nosec G304 -- name comes from the pack manifest and is
		// cross-checked against SHA256SUMS below; extraction is fail-closed
		// (S2-16) and file contents are only parsed, never executed.
		data, err := os.ReadFile(p)
		if err != nil {
			return fmt.Errorf("pack file %s unreadable: %v", name, err)
		}
		if int64(len(data)) != fe.Size {
			return fmt.Errorf("pack file %s size mismatch (manifest %d, got %d)", name, fe.Size, len(data))
		}
		sum := sha256.Sum256(data)
		got := hex.EncodeToString(sum[:])
		if got != fe.SHA256 {
			return fmt.Errorf("pack file %s hash mismatch (manifest %s, got %s)", name, fe.SHA256, got)
		}
		s, ok := sums[name]
		if !ok {
			return fmt.Errorf("SHA256SUMS lacks entry for %s", name)
		}
		if s != got {
			return fmt.Errorf("SHA256SUMS hash mismatch for %s", name)
		}
	}
	for name := range sums {
		if _, ok := m.Files[name]; !ok && name != "manifest.json" && name != "SHA256SUMS" {
			return fmt.Errorf("SHA256SUMS references unknown file %s", name)
		}
	}
	if _, ok := sums["manifest.json"]; !ok {
		return fmt.Errorf("SHA256SUMS lacks entry for manifest.json")
	}
	return nil
}

func readSHA256SUMS(path string) (map[string]string, error) {
	// #nosec G304 -- path is SHA256SUMS inside the pack directory; parsed
	// strictly, never executed.
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read SHA256SUMS: %v", err)
	}
	out := map[string]string{}
	for _, line := range strings.Split(string(b), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		parts := strings.SplitN(line, "  ", 2)
		if len(parts) != 2 {
			return nil, fmt.Errorf("malformed SHA256SUMS line %q", line)
		}
		out[strings.TrimSpace(parts[1])] = strings.TrimSpace(parts[0])
	}
	return out, nil
}

// validateRecordsStreaming re-validates every observation and asset record
// and checks counts against the manifest. For v2 packs it also enforces the
// by_class invariant (Σ by_class == non-fixture observations) with the same
// class rules the producer applies (fail-closed, both sides).
func (p *Pack) validateRecordsStreaming() error {
	obsCount := 0
	byClass := map[string]int{}
	nonFixture := 0
	perSource := map[string]int{}
	// v3: every observation source must be declared in the manifest
	// sources block (fail-closed entitlement crosscheck).
	var declared map[string]bool
	if p.Schema == SchemaIDV3 {
		declared = map[string]bool{}
		for i := range p.Manifest.Sources {
			declared[p.Manifest.Sources[i].Name] = true
		}
	}
	err := StreamObservations(p.Dir, func(o *Observation) error {
		obsCount++
		if obsCount > MaxRecords {
			return fmt.Errorf("pack exceeds max observations %d", MaxRecords)
		}
		if o.Source.Kind != "fixture" {
			nonFixture++
			c := o.Source.Class
			if c == "" {
				c = ClassOfKind(o.Source.Kind)
			}
			byClass[c]++
		}
		perSource[o.Source.Name]++
		if declared != nil && !declared[o.Source.Name] {
			return fmt.Errorf("observation source %q is not declared in the v3 sources block", o.Source.Name)
		}
		return validateObservation(o)
	})
	if err != nil {
		return err
	}
	// v3: per-source pack observation counts must match the declaration.
	if declared != nil {
		if err := checkV3PerSource(p, perSource); err != nil {
			return err
		}
	}
	if p.Schema == SchemaIDV2 || p.Schema == SchemaIDV3 {
		if err := checkByClassInvariant(p, byClass, nonFixture); err != nil {
			return err
		}
	}
	assetsCount, err := streamValidateAssets(p)
	if err != nil {
		return err
	}
	return checkManifestCounts(p, obsCount, assetsCount)
}

// streamValidateAssets streams and validates every asset record under the
// record cap, returning the number of asset records seen.
func streamValidateAssets(p *Pack) (int, error) {
	assetsCount := 0
	err := StreamAssets(p.Dir, func(a *Asset) error {
		assetsCount++
		if assetsCount > MaxRecords {
			return fmt.Errorf("pack exceeds max assets %d", MaxRecords)
		}
		return validateAsset(a)
	})
	return assetsCount, err
}

// checkManifestCounts cross-checks the streamed record counts against the
// manifest counts and the per-file records entries.
func checkManifestCounts(p *Pack, obsCount, assetsCount int) error {
	if obsCount != p.Manifest.Counts.Observations {
		return fmt.Errorf("manifest observations=%d but pack has %d",
			p.Manifest.Counts.Observations, obsCount)
	}
	if assetsCount != p.Manifest.Counts.Assets {
		return fmt.Errorf("manifest assets=%d but pack has %d",
			p.Manifest.Counts.Assets, assetsCount)
	}
	fe, ok := p.Manifest.Files["observations.jsonl"]
	if !ok || fe.Records != int64(obsCount) {
		return fmt.Errorf("observations.jsonl records entry mismatch")
	}
	fe, ok = p.Manifest.Files["assets.jsonl"]
	if !ok || fe.Records != int64(assetsCount) {
		return fmt.Errorf("assets.jsonl records entry mismatch")
	}
	return nil
}

// checkV3PerSource enforces the v3 per-source observation counts and the
// internal-only redistribution marker (fail-closed).
func checkV3PerSource(p *Pack, perSource map[string]int) error {
	for _, e := range p.Manifest.Sources {
		if int64(perSource[e.Name]) != int64(e.PackObservations) {
			return fmt.Errorf("sources entry %q pack_observations %d != %d in content", e.Name, e.PackObservations, perSource[e.Name])
		}
		// fail-closed guard for the marker: an internal-only source with
		// records is only legitimate in a distribution=internal pack
		if e.Redistribution == "internal-only" && e.PackObservations > 0 && p.Manifest.Distribution != "internal" {
			return fmt.Errorf("sources entry %q carries internal-only records outside a distribution=internal pack", e.Name)
		}
	}
	return nil
}

// checkByClassInvariant enforces Σ by_class == non-fixture observations with
// the same class rules the producer applies (fail-closed, both sides).
func checkByClassInvariant(p *Pack, byClass map[string]int, nonFixture int) error {
	sum := 0
	for _, n := range p.Manifest.Counts.ByClass {
		sum += n
	}
	if sum != nonFixture {
		return fmt.Errorf("by_class inconsistent: Σ by_class %d != %d non-fixture observations", sum, nonFixture)
	}
	for c, n := range byClass {
		if p.Manifest.Counts.ByClass[c] != n {
			return fmt.Errorf("by_class[%q] manifest %d != pack %d", c, p.Manifest.Counts.ByClass[c], n)
		}
	}
	return nil
}

func validateObservation(o *Observation) error {
	if !reAssetID.MatchString(o.AssetID) {
		return fmt.Errorf("observation asset_id invalid")
	}
	if !assetTypes[o.Type] {
		return fmt.Errorf("observation type %q invalid", o.Type)
	}
	norm, err := Normalize(o.Type, o.Value)
	if err != nil {
		return err
	}
	if norm != o.Value {
		return fmt.Errorf("observation value %q not canonical", o.Value)
	}
	if o.Type == "service" {
		if err := validateServiceAttrs(o); err != nil {
			return err
		}
	}
	if !rfc3339(o.ObservedAt) || !rfc3339(o.Source.FetchedAt) {
		return fmt.Errorf("observation timestamps not RFC3339")
	}
	if !sourceKinds[o.Source.Kind] {
		return fmt.Errorf("source kind %q invalid", o.Source.Kind)
	}
	if err := validateClass(o.Source.Kind, o.Source.Class, o.Source.ConsentRef); err != nil {
		return err
	}
	if o.Source.Name == "" || o.Source.License == "" {
		return fmt.Errorf("source name/license empty")
	}
	if o.Geo != nil && !reCountry.MatchString(o.Geo.Country) {
		return fmt.Errorf("geo country invalid")
	}
	for k := range o.Attrs {
		if !reAttrKey.MatchString(k) {
			return fmt.Errorf("attr key %q invalid", k)
		}
	}
	if want := AssetID(o.Type, Identity(o.Type, o.Value, o.Attrs)); want != o.AssetID {
		return fmt.Errorf("asset_id mismatch for %s %q", o.Type, o.Value)
	}
	return nil
}

// validateServiceAttrs enforces the service protocol and port attrs.
func validateServiceAttrs(o *Observation) error {
	proto, _ := o.Attrs["protocol"].(string)
	if !map[string]bool{"tcp": true, "udp": true, "sctp": true, "dccp": true}[proto] {
		return fmt.Errorf("service protocol %q invalid", proto)
	}
	switch p := o.Attrs["port"].(type) {
	case int64:
		if p < 0 || p > 65535 {
			return fmt.Errorf("service port %d invalid", p)
		}
	case float64:
		if p < 0 || p > 65535 {
			return fmt.Errorf("service port %v invalid", p)
		}
	case json.Number:
		n, _ := p.Int64()
		if n < 0 || n > 65535 {
			return fmt.Errorf("service port %v invalid", p)
		}
	default:
		return fmt.Errorf("service port missing")
	}
	return nil
}

func validateAsset(a *Asset) error {
	if !reAssetID.MatchString(a.AssetID) {
		return fmt.Errorf("asset asset_id invalid")
	}
	if !assetTypes[a.Type] {
		return fmt.Errorf("asset type %q invalid", a.Type)
	}
	norm, err := Normalize(a.Type, a.Value)
	if err != nil {
		return err
	}
	if norm != a.Value {
		return fmt.Errorf("asset value %q not canonical", a.Value)
	}
	if !rfc3339(a.FirstSeen) || !rfc3339(a.LastSeen) || a.FirstSeen > a.LastSeen {
		return fmt.Errorf("asset %s first/last seen invalid", a.Value)
	}
	return nil
}

// Identity mirrors the producer's canonical identity rule.
func Identity(typ, value string, attrs map[string]any) string {
	if typ == "service" {
		proto, _ := attrs["protocol"].(string)
		port := -1
		switch p := attrs["port"].(type) {
		case int64:
			port = int(p)
		case int:
			port = p
		case float64:
			port = int(p)
		case json.Number:
			n, _ := p.Int64()
			port = int(n)
		}
		return fmt.Sprintf("%s/%d/%s", proto, port, value)
	}
	return value
}

// AssetID mirrors the producer's id derivation.
func AssetID(typ, identity string) string {
	h := sha256.Sum256([]byte(typ + "\x1f" + identity))
	return hex.EncodeToString(h[:])[:32]
}

// Normalize mirrors the producer's canonical normalization.
func Normalize(typ, value string) (string, error) {
	v := strings.TrimSpace(value)
	switch typ {
	case "ip":
		addr, err := netip.ParseAddr(v)
		if err != nil {
			return "", fmt.Errorf("invalid ip %q", value)
		}
		return addr.String(), nil
	case "cidr":
		p, err := netip.ParsePrefix(v)
		if err != nil {
			return "", fmt.Errorf("invalid cidr %q", value)
		}
		return p.Masked().String(), nil
	case "domain":
		v = strings.TrimSuffix(strings.ToLower(v), ".")
		if v == "" || len(v) > 253 {
			return "", fmt.Errorf("invalid domain %q", value)
		}
		labels := strings.Split(v, ".")
		for _, l := range labels {
			if !reLabelCore.MatchString(l) {
				return "", fmt.Errorf("invalid domain %q", value)
			}
		}
		return v, nil
	case "service":
		return strings.ToLower(v), nil
	}
	return "", fmt.Errorf("unknown type %q", typ)
}

func rfc3339(s string) bool {
	t, err := time.Parse(time.RFC3339, s)
	return err == nil && t.Year() >= 2000 && t.Year() <= 2100
}

// StreamObservations reads observations.jsonl line by line.
func StreamObservations(dir string, fn func(*Observation) error) error {
	// #nosec G304 -- observations.jsonl inside the verified pack directory;
	// contents are parsed as JSON, never executed.
	f, err := os.Open(filepath.Join(dir, "observations.jsonl"))
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	dec := json.NewDecoder(bufio.NewReader(f))
	dec.UseNumber()
	for {
		var o Observation
		if err := dec.Decode(&o); err != nil {
			if err == io.EOF {
				return nil
			}
			return fmt.Errorf("observations.jsonl: %v", err)
		}
		if err := fn(&o); err != nil {
			return err
		}
	}
}

// StreamAssets reads assets.jsonl line by line.
func StreamAssets(dir string, fn func(*Asset) error) error {
	// #nosec G304 -- assets.jsonl inside the verified pack directory;
	// contents are parsed as JSON, never executed.
	f, err := os.Open(filepath.Join(dir, "assets.jsonl"))
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	dec := json.NewDecoder(bufio.NewReader(f))
	for {
		var a Asset
		if err := dec.Decode(&a); err != nil {
			if err == io.EOF {
				return nil
			}
			return fmt.Errorf("assets.jsonl: %v", err)
		}
		if err := fn(&a); err != nil {
			return err
		}
	}
}

// extractArchive unpacks a .tar.gz pack with entry-name safety and size caps.
func extractArchive(archivePath, dst string) error {
	// #nosec G304 -- archivePath is the pack archive from the command line /
	// config; entries are extracted fail-closed (S2-16) and parsed only.
	f, err := os.Open(archivePath)
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	gz, err := gzip.NewReader(f)
	if err != nil {
		return err
	}
	defer func() { _ = gz.Close() }()
	tr := tar.NewReader(gz)
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return err
		}
		name := filepath.Clean(hdr.Name)
		if strings.HasPrefix(name, "..") || filepath.IsAbs(name) ||
			strings.Contains(name, ".."+string(os.PathSeparator)) {
			return fmt.Errorf("unsafe archive entry %q", hdr.Name)
		}
		target := filepath.Join(dst, name)
		if !strings.HasPrefix(target, filepath.Clean(dst)+string(os.PathSeparator)) {
			return fmt.Errorf("unsafe archive entry %q", hdr.Name)
		}
		if hdr.Typeflag == tar.TypeDir {
			if err := os.MkdirAll(target, 0o750); err != nil {
				return err
			}
			continue
		}
		if err := os.MkdirAll(filepath.Dir(target), 0o750); err != nil {
			return err
		}
		// #nosec G304 -- target is derived from a traversal-checked archive
		// entry (S2-16 guards above); contents are parsed, never executed.
		out, err := os.OpenFile(target, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
		if err != nil {
			return err
		}
		if err := extractEntry(out, tr, MaxFileBytes, name); err != nil {
			_ = out.Close()
			return err
		}
		if err := out.Close(); err != nil {
			return err
		}
	}
	return nil
}

// extractEntry copies the current tar entry to out under cap. An entry
// larger than cap is refused fail-closed instead of silently truncated
// (S2-16): io.CopyN returns err==nil once cap bytes are copied even when the
// entry continues, so a probe read decides between "exactly cap" (EOF,
// accepted) and "exceeds cap" (one more byte, refused). Mirrors the
// gseer-dataset pack helper; the repos are separate Go modules.
func extractEntry(out io.Writer, tr *tar.Reader, limit int64, name string) error {
	_, cerr := io.CopyN(out, tr, limit)
	switch {
	case cerr == nil:
		var probe [1]byte
		if _, perr := io.ReadFull(tr, probe[:]); perr == nil {
			return fmt.Errorf("extract %s: entry exceeds size cap %d bytes", name, limit)
		}
	case cerr != io.EOF:
		return fmt.Errorf("extract %s: %v", name, cerr)
	}
	return nil
}

// SortedSourceNames returns source names in stable order (for reports).
func SortedSourceNames(m map[string]int) []string {
	names := make([]string, 0, len(m))
	for n := range m {
		names = append(names, n)
	}
	sort.Strings(names)
	return names
}
