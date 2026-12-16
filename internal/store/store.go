// Package store implements the gseer search database on SQLite: schema
// migrations, pack ingestion (append-only observations, upserted asset
// projection) and search queries. The database file is always replaced
// atomically: ingests happen into a staging file that is renamed into place,
// so a failed ingest never corrupts the live database.
package store

import (
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	_ "modernc.org/sqlite" // pure-Go SQLite driver; registers "sqlite" with database/sql

	"github.com/Lutfifakee-Project/gseer/internal/packloader"
)

// SchemaVersion is the current migration level. Phase 1 adds migration 002
// (D-1 ratified: the baseline only ever had migration 001, so the additive
// migration is numbered 002 — append-only rule preserved). P2-1 adds
// migration 003: the ip_asn / prefix_announce accelerators (additive, both
// rebuildable from observations).
const SchemaVersion = 4

// migrations are applied in order; each entry is the SQL for one version.
var migrations = []string{
	// 001: initial schema
	`CREATE TABLE meta (
		k TEXT PRIMARY KEY,
		v TEXT NOT NULL
	);
	CREATE TABLE sources (
		name TEXT PRIMARY KEY,
		kind TEXT NOT NULL,
		url TEXT NOT NULL DEFAULT '',
		license TEXT NOT NULL
	);
	CREATE TABLE assets (
		asset_id TEXT PRIMARY KEY,
		type TEXT NOT NULL,
		value TEXT NOT NULL,
		first_seen TEXT NOT NULL,
		last_seen TEXT NOT NULL,
		active INTEGER NOT NULL DEFAULT 1,
		country TEXT NOT NULL DEFAULT '',
		latest_attrs TEXT NOT NULL DEFAULT '{}',
		sources TEXT NOT NULL DEFAULT '[]'
	);
	CREATE INDEX idx_assets_type_value ON assets(type, value);
	CREATE INDEX idx_assets_value ON assets(value);
	CREATE INDEX idx_assets_active ON assets(active);
	CREATE INDEX idx_assets_last_seen ON assets(last_seen);
	CREATE INDEX idx_assets_type_active ON assets(type, active);
	CREATE TABLE observations (
		asset_id TEXT NOT NULL,
		observed_at TEXT NOT NULL,
		source_name TEXT NOT NULL,
		source_kind TEXT NOT NULL,
		source_url TEXT NOT NULL DEFAULT '',
		source_ref TEXT NOT NULL,
		source_license TEXT NOT NULL,
		attrs TEXT NOT NULL DEFAULT '{}',
		country TEXT NOT NULL DEFAULT '',
		PRIMARY KEY (asset_id, observed_at, source_name, source_ref)
	);
	CREATE INDEX idx_obs_source ON observations(source_name);
	CREATE INDEX idx_obs_time ON observations(observed_at);
	CREATE TABLE service_ports (
		asset_id TEXT NOT NULL,
		protocol TEXT NOT NULL,
		port INTEGER NOT NULL,
		PRIMARY KEY (asset_id, protocol, port)
	);
	CREATE INDEX idx_service_ports_port ON service_ports(port);
	CREATE INDEX idx_service_ports_portproto ON service_ports(port, protocol);`,
	// 002: source_class — additive, nullable (Phase 1). NULL = v1-derived
	// (read-time derivation covers those rows); rows ingested from a pack
	// are backfilled at pack-apply time from the record class or the kind
	// map. Existing rows are never rewritten.
	`ALTER TABLE observations ADD COLUMN source_class TEXT`,
	// 003: ip_asn / prefix_announce accelerators (P2-1, additive and
	// rebuildable): ip records carrying attrs.asn populate ip_asn; cidr
	// records carrying attrs.asn populate prefix_announce. Latest
	// observation wins on conflict; rebuilding from the observations table
	// always reproduces the same content.
	`CREATE TABLE ip_asn (
		asset_value TEXT NOT NULL,
		asn INTEGER NOT NULL,
		source_name TEXT NOT NULL,
		observed_at TEXT NOT NULL,
		PRIMARY KEY (asset_value, asn)
	);
	CREATE INDEX idx_ip_asn_asn ON ip_asn(asn);
	CREATE TABLE prefix_announce (
		prefix TEXT NOT NULL,
		asn INTEGER NOT NULL,
		source_name TEXT NOT NULL,
		observed_at TEXT NOT NULL,
		PRIMARY KEY (prefix, asn)
	);
	CREATE INDEX idx_prefix_announce_asn ON prefix_announce(asn);
	-- backfill: accelerators are rebuildable from the asset projection —
	-- an upgraded v2 database restores accelerator rows for previously
	-- ingested data on this migration (fresh databases: no-op). The value,
	-- type and latest attrs live on assets; the source name is the first
	-- declared source (documented rebuild approximation).
	INSERT OR IGNORE INTO ip_asn(asset_value, asn, source_name, observed_at)
	SELECT value, CAST(REPLACE(UPPER(json_extract(latest_attrs, '$.asn')), 'AS', '') AS INTEGER),
	       COALESCE(json_extract(sources, '$[0]'), ''), last_seen
	FROM assets
	WHERE type = 'ip'
	  AND json_extract(latest_attrs, '$.asn') IS NOT NULL
	  AND CAST(REPLACE(UPPER(json_extract(latest_attrs, '$.asn')), 'AS', '') AS INTEGER) > 0;
	INSERT OR IGNORE INTO prefix_announce(prefix, asn, source_name, observed_at)
	SELECT value, CAST(REPLACE(UPPER(json_extract(latest_attrs, '$.asn')), 'AS', '') AS INTEGER),
	       COALESCE(json_extract(sources, '$[0]'), ''), last_seen
	FROM assets
	WHERE type = 'cidr'
	  AND json_extract(latest_attrs, '$.asn') IS NOT NULL
	  AND CAST(REPLACE(UPPER(json_extract(latest_attrs, '$.asn')), 'AS', '') AS INTEGER) > 0;`,
	// 004: fingerprint search accelerators (B-P7, additive and
	// rebuildable): three expression indexes over the reserved fingerprint
	// attr keys of the asset projection. Rebuilding from the assets table
	// always reproduces the same content; the SQL is a reconstruction
	// (documented in the P2-0 report §8.1) following the migration 003
	// expression pattern — the behavior is pinned by the store_v4 tests.
	`CREATE INDEX idx_assets_attr_app ON assets(LOWER(json_extract(latest_attrs, '$.app')));
	CREATE INDEX idx_assets_attr_product ON assets(LOWER(json_extract(latest_attrs, '$.product')));
	CREATE INDEX idx_assets_attr_version ON assets(LOWER(json_extract(latest_attrs, '$.version')));`,
}

// DB wraps the sqlite handle.
type DB struct {
	sql  *sql.DB
	Path string
}

// Open opens (creating if needed) the database at path and applies pending
// migrations.
func Open(path string) (*DB, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	// constrain pragma via DSN; modernc sqlite supports ?_pragma=...
	dsn := "file:" + path + "?_pragma=journal_mode(WAL)&_pragma=busy_timeout(5000)&_pragma=foreign_keys(1)&_pragma=synchronous(NORMAL)"
	d, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	db := &DB{sql: d, Path: path}
	if err := d.Ping(); err != nil {
		_ = d.Close()
		return nil, fmt.Errorf("open %s: %v", path, err)
	}
	if err := db.migrate(); err != nil {
		_ = d.Close()
		return nil, err
	}
	return db, nil
}

func (db *DB) migrate() error {
	if _, err := db.sql.Exec(`CREATE TABLE IF NOT EXISTS migrations (
		version INTEGER PRIMARY KEY,
		applied_at TEXT NOT NULL)`); err != nil {
		return err
	}
	var current int
	err := db.sql.QueryRow(`SELECT COALESCE(MAX(version),0) FROM migrations`).Scan(&current)
	if err != nil {
		return err
	}
	for v := current; v < len(migrations); v++ {
		tx, err := db.sql.Begin()
		if err != nil {
			return err
		}
		if _, err := tx.Exec(migrations[v]); err != nil {
			_ = tx.Rollback()
			return fmt.Errorf("migration %d: %v", v+1, err)
		}
		if _, err := tx.Exec(`INSERT INTO migrations(version, applied_at) VALUES (?, ?)`,
			v+1, nowRFC3339()); err != nil {
			_ = tx.Rollback()
			return err
		}
		if err := tx.Commit(); err != nil {
			return err
		}
	}
	return nil
}

// Close closes the database.
func (db *DB) Close() error { return db.sql.Close() }

// Query runs a read-only query (used by the search engine).
func (db *DB) Query(q string, args ...any) (*sql.Rows, error) { return db.sql.Query(q, args...) }

// QueryRow runs a single-row read query.
func (db *DB) QueryRow(q string, args ...any) *sql.Row { return db.sql.QueryRow(q, args...) }

// Exec runs a statement against the database (test and maintenance use).
func (db *DB) Exec(q string, args ...any) (sql.Result, error) { return db.sql.Exec(q, args...) }

// IntegrityCheck runs PRAGMA integrity_check.
func (db *DB) IntegrityCheck() (string, error) {
	var res string
	err := db.sql.QueryRow(`PRAGMA integrity_check`).Scan(&res)
	return res, err
}

// MigrationsCurrent reports whether the schema is at SchemaVersion.
func (db *DB) MigrationsCurrent() (bool, error) {
	var current int
	err := db.sql.QueryRow(`SELECT COALESCE(MAX(version),0) FROM migrations`).Scan(&current)
	return current == SchemaVersion, err
}

func nowRFC3339() string { return time.Now().UTC().Format("2006-01-02T15:04:05Z") }

// ---- ingestion ----

// IngestResult summarizes one pack ingestion.
type IngestResult struct {
	NewObservations      int            `json:"new_observations"`
	ExistingObservations int            `json:"existing_observations"`
	AssetsUpserted       int            `json:"assets_upserted"`
	NewAssets            int            `json:"new_assets"`
	SourcesUpserted      int            `json:"sources_upserted"`
	ServicePorts         int            `json:"service_ports"`
	IPASNRows            int            `json:"ip_asn_rows"`
	PrefixAnnounceRows   int            `json:"prefix_announce_rows"`
	ManifestSnapshot     string         `json:"snapshot_id"`
	ManifestVersion      string         `json:"dataset_version"`
	ManifestSHA256       string         `json:"manifest_sha256"`
	BySource             map[string]int `json:"by_source,omitempty"`
}

// IngestStream ingests a verified pack into the database, appending
// observations (history is never deleted) and upserting the asset
// projection. All work happens in one transaction: either the whole pack is
// applied or nothing changes.
// IngestStream ingests a pack atomically: observations (append-only), the
// sources registry, the asset projection, stale marking, the service-port
// and ASN accelerators and the dataset metadata, all inside one
// transaction. Phases live in ingestObservations / ingestAssets /
// markStaleAssets / writeDatasetMeta.
func (db *DB) IngestStream(p *packloader.Pack) (*IngestResult, error) {
	m := p.Manifest
	manifestBytes, err := os.ReadFile(filepath.Join(p.Dir, "manifest.json"))
	if err != nil {
		return nil, err
	}
	sum := sha256hex(manifestBytes)

	// duplicate protection: the same pack applied twice is a no-op
	var existingSnap string
	_ = db.sql.QueryRow(`SELECT v FROM meta WHERE k='dataset.snapshot_id'`).Scan(&existingSnap)
	if existingSnap == m.SnapshotID {
		return &IngestResult{
			ManifestSnapshot: m.SnapshotID,
			ManifestVersion:  m.DatasetVersion,
			ManifestSHA256:   sum,
		}, nil
	}

	tx, err := db.sql.Begin()
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()

	res := &IngestResult{
		ManifestSnapshot: m.SnapshotID,
		ManifestVersion:  m.DatasetVersion,
		ManifestSHA256:   sum,
		BySource:         map[string]int{},
	}
	var assetsBefore int
	_ = db.sql.QueryRow(`SELECT COUNT(*) FROM assets`).Scan(&assetsBefore)

	if err := db.ingestObservations(tx, p, res); err != nil {
		return nil, err
	}

	// sources registry: hydrated from pack provenance documents
	if err := db.hydrateSources(tx, p); err != nil {
		return nil, err
	}

	activeIDs, err := db.ingestAssets(tx, p, res)
	if err != nil {
		return nil, err
	}

	// stale marking: assets previously active but absent from this pack's
	// active projection become inactive (stale). They are never deleted.
	if err := markStaleAssets(tx, activeIDs); err != nil {
		return nil, err
	}

	// query planner statistics: without ANALYZE the planner picked
	// idx_assets_active (1.34M rows, non-selective) over idx_assets_value
	// for containment lookups on the live 1.4M-asset dataset — ~500ms per
	// query. Fresh stats after every ingest keep the planner honest
	// (one-time ~1-2s per update).
	if _, err := tx.Exec(`ANALYZE`); err != nil {
		return nil, err
	}
	if err := writeDatasetMeta(tx, p, sum); err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	var assetsAfter int
	_ = db.sql.QueryRow(`SELECT COUNT(*) FROM assets`).Scan(&assetsAfter)
	res.NewAssets = assetsAfter - assetsBefore
	return res, nil
}

// ingestObservations streams the pack observations into the append-only
// observations table and maintains the service-port and ASN accelerators.
func (db *DB) ingestObservations(tx *sql.Tx, p *packloader.Pack, res *IngestResult) error {
	// observations: append-only (INSERT OR IGNORE keeps prior history);
	// source_class is backfilled at pack-apply time from the record class
	// or the kind map (fixture rows stay NULL — synthetic data carries no
	// class); pre-existing rows are never rewritten.
	insObs, err := tx.Prepare(`INSERT OR IGNORE INTO observations
		(asset_id, observed_at, source_name, source_kind, source_url, source_ref, source_license, attrs, country, source_class)
		VALUES (?,?,?,?,?,?,?,?,?,?)`)
	if err != nil {
		return err
	}
	defer func() { _ = insObs.Close() }()
	return packloader.StreamObservations(p.Dir, func(o *packloader.Observation) error {
		return ingestOneObservation(tx, insObs, o, res)
	})
}

// ingestOneObservation inserts one observation row and updates the
// service-port index and ASN accelerator tables for ip/cidr records.
func ingestOneObservation(tx *sql.Tx, insObs *sql.Stmt, o *packloader.Observation, res *IngestResult) error {
	attrsJSON := "{}"
	if len(o.Attrs) > 0 {
		b, err := json.Marshal(o.Attrs)
		if err != nil {
			return err
		}
		attrsJSON = string(b)
	}
	country := ""
	if o.Geo != nil {
		country = o.Geo.Country
	}
	// class backfill: record class else kind map; fixture stays NULL
	var class any
	if o.Source.Kind != "fixture" {
		c := o.Source.Class
		if c == "" {
			c = packloader.ClassOfKind(o.Source.Kind)
		}
		if c != "" {
			class = c
		}
	}
	r, err := insObs.Exec(o.AssetID, o.ObservedAt, o.Source.Name, o.Source.Kind,
		o.Source.URL, o.Source.Ref, o.Source.License, attrsJSON, country, class)
	if err != nil {
		return fmt.Errorf("observation %s@%s: %v", o.AssetID, o.ObservedAt, err)
	}
	aff, _ := r.RowsAffected()
	if aff == 1 {
		res.NewObservations++
		res.BySource[o.Source.Name]++
	} else {
		res.ExistingObservations++
	}
	// service port index
	if o.Type == "service" {
		port := portOf(o.Attrs)
		proto, _ := o.Attrs["protocol"].(string)
		if port >= 0 && proto != "" {
			if _, err := tx.Exec(`INSERT OR IGNORE INTO service_ports(asset_id, protocol, port) VALUES (?,?,?)`,
				o.AssetID, proto, port); err != nil {
				return err
			}
			res.ServicePorts++
		}
	}
	// accelerator population (migration 003): ip/cidr records carrying
	// attrs.asn feed the rebuildable ip_asn / prefix_announce tables.
	// Latest observation wins on conflict.
	if o.Type == "ip" || o.Type == "cidr" {
		if asn := asnOf(o.Attrs); asn > 0 {
			if o.Type == "ip" {
				if _, err := tx.Exec(`INSERT INTO ip_asn(asset_value, asn, source_name, observed_at) VALUES (?,?,?,?)
			ON CONFLICT(asset_value, asn) DO UPDATE SET
				source_name = CASE WHEN excluded.observed_at > ip_asn.observed_at THEN excluded.source_name ELSE ip_asn.source_name END,
				observed_at = MAX(ip_asn.observed_at, excluded.observed_at)`,
					o.Value, asn, o.Source.Name, o.ObservedAt); err != nil {
					return err
				}
				res.IPASNRows++
			} else {
				if _, err := tx.Exec(`INSERT INTO prefix_announce(prefix, asn, source_name, observed_at) VALUES (?,?,?,?)
			ON CONFLICT(prefix, asn) DO UPDATE SET
				source_name = CASE WHEN excluded.observed_at > prefix_announce.observed_at THEN excluded.source_name ELSE prefix_announce.source_name END,
				observed_at = MAX(prefix_announce.observed_at, excluded.observed_at)`,
					o.Value, asn, o.Source.Name, o.ObservedAt); err != nil {
					return err
				}
				res.PrefixAnnounceRows++
			}
		}
	}
	return nil
}

// ingestAssets streams the pack asset projection into the assets table
// and returns the active asset ids for stale marking.
func (db *DB) ingestAssets(tx *sql.Tx, p *packloader.Pack, res *IngestResult) ([]string, error) {
	m := p.Manifest
	upAsset, err := tx.Prepare(`INSERT INTO assets
		(asset_id, type, value, first_seen, last_seen, active, country, latest_attrs, sources)
		VALUES (?,?,?,?,?,?,?,?,?)
		ON CONFLICT(asset_id) DO UPDATE SET
			first_seen = MIN(excluded.first_seen, assets.first_seen),
			last_seen  = MAX(excluded.last_seen, assets.last_seen),
			active     = excluded.active,
			country    = CASE WHEN excluded.country != '' THEN excluded.country ELSE assets.country END,
			latest_attrs = excluded.latest_attrs,
			sources    = excluded.sources`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = upAsset.Close() }()

	activeIDs := make([]string, 0, m.Counts.ActiveAssets)

	err = packloader.StreamAssets(p.Dir, func(a *packloader.Asset) error {
		sourcesJSON, _ := json.Marshal(a.Sources)
		attrsJSON := "{}"
		if len(a.LatestAttrs) > 0 {
			b, err := json.Marshal(a.LatestAttrs)
			if err != nil {
				return err
			}
			attrsJSON = string(b)
		}
		active := 0
		if a.Active {
			active = 1
			activeIDs = append(activeIDs, a.AssetID)
		}
		if _, err := upAsset.Exec(a.AssetID, a.Type, a.Value, a.FirstSeen, a.LastSeen,
			active, a.Country, attrsJSON, string(sourcesJSON)); err != nil {
			return fmt.Errorf("asset %s: %v", a.Value, err)
		}
		res.AssetsUpserted++
		return nil
	})
	if err != nil {
		return nil, err
	}
	return activeIDs, nil
}

// markStaleAssets stages the active set in a temp table so the NOT IN
// comparison sees the full set (a chunked NOT IN would zero assets
// outside each chunk) and deactivates assets absent from the pack.
func markStaleAssets(tx *sql.Tx, activeIDs []string) error {
	if _, err := tx.Exec(`CREATE TEMP TABLE IF NOT EXISTS active_ids (
		asset_id TEXT PRIMARY KEY)`); err != nil {
		return err
	}
	if _, err := tx.Exec(`DELETE FROM active_ids`); err != nil {
		return err
	}
	insActive, err := tx.Prepare(`INSERT OR IGNORE INTO active_ids(asset_id) VALUES (?)`)
	if err != nil {
		return err
	}
	defer func() { _ = insActive.Close() }()
	for _, id := range activeIDs {
		if _, err := insActive.Exec(id); err != nil {
			return err
		}
	}
	if _, err := tx.Exec(`UPDATE assets SET active = 0 WHERE active = 1 AND asset_id NOT IN (SELECT asset_id FROM active_ids)`); err != nil {
		return err
	}
	if _, err := tx.Exec(`DELETE FROM active_ids`); err != nil {
		return err
	}
	return nil
}

// writeDatasetMeta records the dataset identity, counts, freshness and
// producer metadata rows for the ingested pack.
func writeDatasetMeta(tx *sql.Tx, p *packloader.Pack, sum string) error {
	m := p.Manifest
	recordSchema := packloader.RecordIDV1 // v1 pack: unchanged vs baseline
	if p.Schema == packloader.SchemaIDV2 || p.Schema == packloader.SchemaIDV3 {
		recordSchema = packloader.RecordIDV2
	}
	producerCommit := "unknown"
	if m.Producer != nil && m.Producer.Commit != "" {
		producerCommit = m.Producer.Commit
	}
	for _, kv := range [][2]string{
		{"dataset.snapshot_id", m.SnapshotID},
		{"dataset.previous_snapshot_id", m.PreviousSnapshotID},
		{"dataset.version", m.DatasetVersion},
		{"dataset.manifest_sha256", sum},
		{"dataset.created_at", m.CreatedAt},
		{"dataset.observations", itoa(m.Counts.Observations)},
		{"dataset.assets", itoa(m.Counts.Assets)},
		{"dataset.active_assets", itoa(m.Counts.ActiveAssets)},
		{"dataset.inactive_assets", itoa(m.Counts.InactiveAssets)},
		{"dataset.by_type", mustJSON(m.Counts.ByType)},
		{"dataset.by_source", mustJSON(m.Counts.BySource)},
		{"dataset.by_country", mustJSON(m.Counts.ByCountry)},
		{"dataset.freshness.newest", m.Freshness.NewestObservation},
		{"dataset.freshness.oldest", m.Freshness.OldestObservation},
		{"dataset.freshness.snapshot_finished_at", m.Freshness.SnapshotFinishedAt},
		{"dataset.retention_policy", m.RetentionPolicy},
		{"dataset.license_notice", m.LicenseNotice},
		{"schema.record", recordSchema},
		{"dataset.pack_schema", p.Schema},
		{"dataset.producer_commit", producerCommit},
		{"dataset.by_class", mustJSON(m.Counts.ByClass)},
		{"ingest.last_at", nowRFC3339()},
	} {
		if _, err := tx.Exec(`INSERT INTO meta(k, v) VALUES (?, ?)
			ON CONFLICT(k) DO UPDATE SET v=excluded.v`, kv[0], kv[1]); err != nil {
			return err
		}
	}
	return nil
}

// hydrateSources fills sources kind/url/license from the pack provenance docs.
func (db *DB) hydrateSources(tx *sql.Tx, p *packloader.Pack) error {
	provDir := filepath.Join(p.Dir, "provenance")
	entries, err := os.ReadDir(provDir)
	if err != nil {
		return nil // no provenance dir: not fatal
	}
	for _, e := range entries {
		if !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		// #nosec G304 -- file name is enumerated from the pack's own provenance
		// directory (os.ReadDir), never from user-supplied input.
		b, err := os.ReadFile(filepath.Join(provDir, e.Name()))
		if err != nil {
			continue
		}
		var prov struct {
			Source  string `json:"source"`
			Kind    string `json:"kind"`
			URL     string `json:"url"`
			License string `json:"license"`
		}
		if json.Unmarshal(b, &prov) != nil || prov.Source == "" {
			continue
		}
		if _, err := tx.Exec(`INSERT INTO sources(name, kind, url, license) VALUES (?,?,?,?)
			ON CONFLICT(name) DO UPDATE SET
				kind = CASE WHEN excluded.kind != '' THEN excluded.kind ELSE sources.kind END,
				url = CASE WHEN excluded.url != '' THEN excluded.url ELSE sources.url END,
				license = CASE WHEN excluded.license != '' THEN excluded.license ELSE sources.license END`,
			prov.Source, prov.Kind, prov.URL, prov.License); err != nil {
			return err
		}
	}
	return nil
}

func portOf(attrs map[string]any) int {
	switch p := attrs["port"].(type) {
	case int64:
		return int(p)
	case int:
		return p
	case float64:
		return int(p)
	case json.Number:
		n, _ := p.Int64()
		return int(n)
	}
	return -1
}

// asnOf parses attrs.asn into an AS number ("13335", "AS13335" or a JSON
// number); 0 when absent or malformed.
func asnOf(attrs map[string]any) int64 {
	switch v := attrs["asn"].(type) {
	case string:
		s := strings.TrimSpace(strings.TrimPrefix(strings.ToUpper(strings.TrimSpace(v)), "AS"))
		n, err := strconv.ParseUint(s, 10, 32)
		if err != nil || n == 0 {
			return 0
		}
		return int64(n)
	case json.Number:
		n, err := v.Int64()
		if err != nil || n <= 0 || n > int64(^uint32(0)) {
			return 0
		}
		return n
	case float64:
		if v <= 0 || v > float64(^uint32(0)) {
			return 0
		}
		return int64(v)
	case int64:
		if v <= 0 || v > int64(^uint32(0)) {
			return 0
		}
		return v
	}
	return 0
}

func sha256hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func itoa(n int) string { return fmt.Sprintf("%d", n) }

func mustJSON(v any) string {
	if v == nil {
		return "{}"
	}
	b, err := json.Marshal(v)
	if err != nil {
		return "{}"
	}
	return string(b)
}
