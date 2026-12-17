// Package setupcmd implements gseer setup: real initial configuration —
// home directories, config file, storage preparation, migrations, dataset
// initialization from a pack and initial data readiness reporting. It never
// reports success when data or verification failed.
package setupcmd

import (
	"database/sql"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/Lutfifakee-Project/gseer/internal/config"
	"github.com/Lutfifakee-Project/gseer/internal/packloader"
	"github.com/Lutfifakee-Project/gseer/internal/store"
	"github.com/Lutfifakee-Project/gseer/internal/updater"
)

// Result is the setup outcome.
type Result struct {
	Home            string `json:"home"`
	ConfigPath      string `json:"config_path"`
	DBPath          string `json:"db_path"`
	PackPath        string `json:"pack_path"`
	DatasetVersion  string `json:"dataset_version"`
	SnapshotID      string `json:"snapshot_id"`
	Assets          int    `json:"assets"`
	Observations    int    `json:"observations"`
	ActiveAssets    int    `json:"active_assets"`
	NewObservations int    `json:"new_observations,omitempty"`
	AlreadyReady    bool   `json:"already_ready"`
	Ready           bool   `json:"ready"`
	Note            string `json:"note,omitempty"`
}

// DefaultDatasetURL is the canonical living-dataset pack, published by the
// gseer-dataset "Dataset update" workflow as a release asset
// (releases/latest/download). A bare `gseer setup` on a fresh machine
// targets this URL; --pack still overrides it.
const DefaultDatasetURL = "https://github.com/Lutfifakee-Project/gseer-dataset/releases/latest/download/pack.tar.gz"

// resolvePackSource implements the setup pack precedence: explicit --pack
// argument, then the configured update.source, then DefaultDatasetURL. The
// bool reports whether the default was applied (fetch errors for the default
// get a first-release hint).
func resolvePackSource(packArg, cfgSource string) (string, bool) {
	if packArg != "" {
		return packArg, false
	}
	if cfgSource != "" {
		return cfgSource, false
	}
	return DefaultDatasetURL, true
}

// Run executes setup. packArg may be empty to reuse the configured source.
func Run(cfg *config.Config, packArg string, force bool) (*Result, error) {
	res := &Result{Home: cfg.Home}

	// 1. home + config
	if err := os.MkdirAll(cfg.Home, 0o700); err != nil {
		return nil, fmt.Errorf("create home: %v", err)
	}
	configPath := filepath.Join(cfg.Home, "config.toml")
	res.ConfigPath = configPath
	if err := config.WriteDefault(cfg.Home); err != nil {
		return nil, fmt.Errorf("write config: %v", err)
	}

	// 2. storage preparation
	dbPath := cfg.DBPath()
	res.DBPath = dbPath
	if err := os.MkdirAll(filepath.Dir(dbPath), 0o700); err != nil {
		return nil, fmt.Errorf("create storage dir: %v", err)
	}

	// 3. pack source resolution: explicit --pack beats the configured
	// update.source; a fresh machine (no configured source, no --pack)
	// falls back to DefaultDatasetURL — the owner-specified user journey
	// install → setup → ready needs no flags (owner decision 2026-12-17).
	packPath, defaulted := resolvePackSource(packArg, cfg.Update.Source)
	// Release blocker 2026-12-11: a relative --pack was recorded verbatim into
	// update.source; a later doctor run from a different working directory
	// failed "source path missing". Local paths are therefore normalized to
	// absolute form BEFORE anything is recorded or opened; remote sources
	// (http/https URLs) pass through untouched.
	packPath, err := normalizeSourcePath(packPath)
	if err != nil {
		return nil, err
	}
	res.PackPath = packPath

	// verify the pack fully before touching storage. Remote sources
	// (https URLs) are fetched and verified through the updater's fetch
	// policy — https-only, size-capped, S2-15 redirect guard — and the
	// URL itself is what gets recorded as update.source.
	var p *packloader.Pack
	if isRemoteSource(packPath) {
		fetched, _, ferr := updater.FetchSource(cfg, packPath)
		if ferr != nil {
			if defaulted {
				return nil, fmt.Errorf("pack fetch failed: %v\n       note: the living dataset publishes at this URL after the first gseer-dataset 'Dataset update' workflow run — until then use --pack <pack file>", ferr)
			}
			return nil, fmt.Errorf("pack fetch failed: %v", ferr)
		}
		p = fetched
	} else {
		opened, oerr := packloader.Open(packPath)
		if oerr != nil {
			return nil, fmt.Errorf("pack verification failed: %v", oerr)
		}
		p = opened
	}
	defer p.Close()
	res.DatasetVersion = p.Manifest.DatasetVersion
	res.SnapshotID = p.Manifest.SnapshotID
	res.Assets = p.Manifest.Counts.Assets
	res.Observations = p.Manifest.Counts.Observations
	res.ActiveAssets = p.Manifest.Counts.ActiveAssets

	// 4. record the source into config (persist packPath)
	if err := writeSourceIntoConfig(configPath, packPath); err != nil {
		return nil, fmt.Errorf("record update.source: %v", err)
	}

	// 5. migrations + ingest
	if _, err := os.Stat(dbPath); err == nil {
		return applyExistingDB(cfg, p, packPath, force, res)
	}
	if err := applyFreshInstall(dbPath, p, res); err != nil {
		return nil, err
	}
	return res, nil
}

// applyExistingDB reuses an existing database: same snapshot means setup is
// already done (unless --force); a different snapshot is applied as an
// append-only update.
func applyExistingDB(cfg *config.Config, p *packloader.Pack, packPath string, force bool, res *Result) (*Result, error) {
	dbPath := cfg.DBPath()
	// existing database: check whether the same snapshot is present
	db, err := sql.Open("sqlite", "file:"+dbPath+"?_pragma=busy_timeout(5000)")
	if err != nil {
		return nil, err
	}
	var snap string
	err = db.QueryRow(`SELECT v FROM meta WHERE k='dataset.snapshot_id'`).Scan(&snap)
	_ = db.Close()
	if err == nil && snap == p.Manifest.SnapshotID && !force {
		res.AlreadyReady = true
		res.Ready = true
		res.Note = "database already contains this dataset snapshot"
		return res, nil
	}
	// different snapshot: apply as an update (append-only, atomic)
	ur, err := updater.Update(cfg, packPath)
	if err != nil {
		return nil, err
	}
	res.NewObservations = ur.NewObservations
	res.Ready = true
	res.Note = "existing database updated to new snapshot (observations retained)"
	return res, nil
}

// applyFreshInstall ingests the pack into a staging database and places it
// atomically as the first database.
func applyFreshInstall(dbPath string, p *packloader.Pack, res *Result) error {
	stagingPath := dbPath + ".staging"
	_ = os.Remove(stagingPath)
	_ = os.Remove(stagingPath + "-wal")
	_ = os.Remove(stagingPath + "-shm")
	stDB, err := store.Open(stagingPath)
	if err != nil {
		return fmt.Errorf("staging database: %v", err)
	}
	ing, err := stDB.IngestStream(p)
	if err != nil {
		_ = stDB.Close()
		_ = os.Remove(stagingPath)
		_ = os.Remove(stagingPath + "-wal")
		_ = os.Remove(stagingPath + "-shm")
		return fmt.Errorf("ingest failed: %v", err)
	}
	if err := stDB.Close(); err != nil {
		return err
	}
	if err := walCheckpoint(stagingPath); err != nil {
		return err
	}
	// atomic placement
	for _, suffix := range []string{"", "-wal", "-shm"} {
		if _, err := os.Stat(stagingPath + suffix); err == nil {
			if err := os.Rename(stagingPath+suffix, dbPath+suffix); err != nil {
				return err
			}
		}
	}
	_ = os.Remove(dbPath + "-wal")
	_ = os.Remove(dbPath + "-shm")
	res.NewObservations = ing.NewObservations
	res.Ready = true
	return nil
}

func walCheckpoint(path string) error {
	db, err := sql.Open("sqlite", "file:"+path+"?_pragma=busy_timeout(5000)")
	if err != nil {
		return err
	}
	defer func() { _ = db.Close() }()
	_, err = db.Exec(`PRAGMA wal_checkpoint(TRUNCATE)`)
	return err
}

// writeSourceIntoConfig sets update.source in the config file.
//
// G703 triage (security): path is caller-supplied but structurally confined —
// the only production caller passes filepath.Join(cfg.Home, "config.toml"),
// where cfg.Home comes from the user's own environment. The value written is
// validated by validateSourceValue to prevent config injection via quotes or
// control characters.
func writeSourceIntoConfig(path, source string) error {
	if err := validateSourceValue(source); err != nil {
		return err
	}
	// #nosec G304 -- path is the gseer config.toml under GSEER_HOME (see the
	// G703 triage above), never user-supplied URL input.
	b, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	out, replaced := replaceSource(string(b), source)
	if !replaced {
		return fmt.Errorf("config lacks update.source entry")
	}
	// #nosec G703 -- see the triage in the doc comment above: caller-supplied
	// path structurally confined to GSEER_HOME; value validated by
	// validateSourceValue before writing.
	return os.WriteFile(path, []byte(out), 0o600)
}

// normalizeSourcePath converts a local pack path to its absolute form so the
// recorded update.source resolves independently of the working directory.
// Remote sources (http/https URLs) are returned unchanged.
func normalizeSourcePath(source string) (string, error) {
	if isRemoteSource(source) || filepath.IsAbs(source) {
		return source, nil
	}
	abs, err := filepath.Abs(source)
	if err != nil {
		return "", fmt.Errorf("resolve pack path: %v", err)
	}
	return abs, nil
}

// isRemoteSource reports whether source is an http(s) URL rather than a
// filesystem path. Mirrors doctor.hasPrefixHTTP semantics so the setup-
// recorded value keeps working with the doctor connectivity check and the
// updater's https-only redirect policy.
func isRemoteSource(source string) bool {
	return strings.HasPrefix(source, "https://") || strings.HasPrefix(source, "http://")
}

// validateSourceValue rejects source values that could break out of the
// `source = "…"` TOML line when embedded verbatim: closing quotes terminate
// the string and control characters (newline, tab, NUL, …) start new config
// directives. Legitimate pack paths never contain either.
func validateSourceValue(source string) error {
	if source == "" {
		return fmt.Errorf("source value is empty")
	}
	for _, r := range source {
		if r == '"' || r == '\\' || r < 0x20 || r == 0x7f {
			return fmt.Errorf("source value contains invalid character %q", r)
		}
	}
	return nil
}

// replaceSource sets update.source to the given value, replacing whatever
// value (including empty) the current config holds on the first
// `source = "…"` line.
func replaceSource(content, source string) (string, bool) {
	re := regexp.MustCompile(`(?m)^(\s*source\s*=\s*)"[^"]*"\s*$`)
	m := re.FindStringSubmatchIndex(content)
	if m == nil {
		return content, false
	}
	var sb strings.Builder
	sb.WriteString(content[:m[3]]) // everything up to and including `source = `
	sb.WriteString(`"` + source + `"`)
	sb.WriteString(content[m[1]:]) // rest after the replaced line
	return sb.String(), true
}
