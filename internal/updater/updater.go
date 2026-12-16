// Package updater implements gseer update: fetch a pack from the configured
// source (local path or https URL), verify it fully, ingest into a staging
// database file, then atomically swap it into place. A journal records the
// update state so an interrupted update is either finished or discarded on
// the next run; the previous database is kept for explicit rollback.
//
// Integrity rules:
//   - the previous valid dataset is never touched until the new one is fully
//     ingested and verified;
//   - a failed update leaves the old database in place and usable;
//   - observation history is append-only across updates.
package updater

import (
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Lutfifakee-Project/gseer/internal/config"
	"github.com/Lutfifakee-Project/gseer/internal/httpsredirect"
	"github.com/Lutfifakee-Project/gseer/internal/packloader"
	"github.com/Lutfifakee-Project/gseer/internal/version"
)

// Result summarizes one update run.
type Result struct {
	Action               string `json:"action"` // updated | up-to-date | recovered | rolled-back
	Source               string `json:"source"`
	Before               string `json:"before_snapshot,omitempty"`
	After                string `json:"after_snapshot,omitempty"`
	DatasetVersion       string `json:"dataset_version,omitempty"`
	NewObservations      int    `json:"new_observations,omitempty"`
	ExistingObservations int    `json:"existing_observations,omitempty"`
	NewAssets            int    `json:"new_assets,omitempty"`
	ManifestSHA256       string `json:"manifest_sha256,omitempty"`
	Note                 string `json:"note,omitempty"`
}

// Journal is the on-disk update state record.
type Journal struct {
	StartedAt   string `json:"started_at"`
	StagingPath string `json:"staging_path"`
	Source      string `json:"source"`
	State       string `json:"state"` // ingesting | staged | committed
	ManifestSHA string `json:"manifest_sha256,omitempty"`
	PackPath    string `json:"pack_path,omitempty"`
}

// FetchClientConstructor builds the http client used for pack downloads.
type FetchClientConstructor func(timeout time.Duration) *http.Client

// newFetchClient is the seam for fetch-client construction: production
// builds a system-trust https client with the S2-15 redirect policy; tests
// swap it for a client that trusts the httptest TLS server certificate.
var newFetchClient FetchClientConstructor = func(timeout time.Duration) *http.Client {
	return &http.Client{Timeout: timeout, CheckRedirect: httpsredirect.Policy}
}

// SwapFetchClientForTest is the documented test seam for cross-package tests
// (e.g. setupcmd's setup-from-URL test): it replaces the fetch-client
// constructor so the https fetch trusts the test TLS server. Returns the
// previous constructor for RestoreFetchClientForTest. Production code must
// never call this.
func SwapFetchClientForTest(f FetchClientConstructor) FetchClientConstructor {
	prev := newFetchClient
	newFetchClient = f
	return prev
}

// RestoreFetchClientForTest puts back a constructor returned by
// SwapFetchClientForTest.
func RestoreFetchClientForTest(prev FetchClientConstructor) {
	newFetchClient = prev
}

// packDownloadLimit is the decompressed-download cap for one pack fetch
// (release assets stay well below 2 GiB; the cap refuses pathological
// responses instead of exhausting disk).
const packDownloadLimit = int64(2 << 30) // 2 GiB

// FetchPack resolves the configured source into a verified pack. https URLs
// are downloaded to a temp file first (https only, size-capped, timeout).
func FetchPack(cfg *config.Config) (*packloader.Pack, string, error) {
	return FetchSource(cfg, cfg.Update.Source)
}

// FetchSource is FetchPack with an explicit source (used by setup --pack <URL>
// before the source is recorded into the config): local file sources open
// directly, https URLs download to a temp file first (https only,
// size-capped, S2-15 redirect policy), everything else is refused.
func FetchSource(cfg *config.Config, src string) (*packloader.Pack, string, error) {
	if config.IsFileSource(src) {
		p, err := packloader.Open(src)
		return p, src, err
	}
	if strings.HasPrefix(src, "https://") {
		tmp, err := os.CreateTemp("", "gseer-update-*.tar.gz")
		if err != nil {
			return nil, src, err
		}
		path := tmp.Name()
		// keep the handle open for the copy below — closing before the
		// download would turn every fetch into "file already closed"
		// (the latent bug this test seam exists to catch)
		// S2-15: https-only redirect policy — a pack-download redirect must
		// never silently downgrade to plaintext (no external trust anchor
		// exists for packs, so a downgraded fetch could substitute a
		// self-consistent malicious pack).
		client := newFetchClient(time.Duration(cfg.Update.TimeoutSeconds) * time.Second)
		req, err := http.NewRequest(http.MethodGet, src, nil)
		if err != nil {
			_ = os.Remove(path)
			return nil, src, err
		}
		req.Header.Set("User-Agent", "GSEER/"+version.Version)
		resp, err := client.Do(req)
		if err != nil {
			_ = os.Remove(path)
			return nil, src, err
		}
		defer func() { _ = resp.Body.Close() }()
		if resp.StatusCode != http.StatusOK {
			_ = os.Remove(path)
			return nil, src, fmt.Errorf("download %s: HTTP %d", src, resp.StatusCode)
		}
		limit := packDownloadLimit
		n, err := io.CopyN(tmp, io.LimitReader(resp.Body, limit+1), limit+1)
		if err != nil && err != io.EOF {
			_ = tmp.Close()
			_ = os.Remove(path)
			return nil, src, err
		}
		if n > limit {
			_ = tmp.Close()
			_ = os.Remove(path)
			return nil, src, fmt.Errorf("download exceeds size limit (%d bytes)", limit)
		}
		if err := tmp.Close(); err != nil {
			_ = os.Remove(path)
			return nil, src, err
		}
		p, err := packloader.Open(path)
		if err != nil {
			_ = os.Remove(path)
			return nil, src, err
		}
		return p, src, nil
	}
	return nil, src, fmt.Errorf("update source %q must be a local path or https:// URL", src)
}

// Update performs a full update cycle with journal + atomic swap.
func Update(cfg *config.Config, overridePack string) (*Result, error) {
	dbPath := cfg.DBPath()
	journalPath := cfg.JournalPath()

	// recover any interrupted update first
	rec, err := Recover(cfg)
	if err != nil {
		return nil, err
	}

	beforeSnap := readInstalledSnapshot(dbPath)

	// resolve + verify pack
	p, packPath, err := resolvePack(cfg, overridePack)
	if err != nil {
		return nil, err
	}
	defer p.Close()

	// up-to-date check: same snapshot id → no-op
	if res, up := upToDateResult(dbPath, p, packPath); up {
		return res, nil
	}

	// stage into a new database file seeded from the current database (so
	// observation history and prior projections are preserved), or empty on
	// first install
	stagingPath := dbPath + ".staging"
	for _, p2 := range []string{stagingPath, stagingPath + "-wal", stagingPath + "-shm"} {
		_ = os.Remove(p2)
	}
	if _, err := os.Stat(dbPath); err == nil {
		if err := copyDatabase(dbPath, stagingPath); err != nil {
			return nil, fmt.Errorf("seed staging from current dataset: %v", err)
		}
	}

	manifestBytes, _ := os.ReadFile(filepath.Join(p.Dir, "manifest.json"))
	sum := sha256hex(manifestBytes)

	journal := Journal{
		StartedAt:   nowRFC3339(),
		StagingPath: stagingPath,
		Source:      packPath,
		State:       "ingesting",
		ManifestSHA: sum,
		PackPath:    packPath,
	}
	if err := writeJournal(journalPath, &journal); err != nil {
		return nil, err
	}

	stDB, err := openOrCreate(stagingPath)
	if err != nil {
		return nil, err
	}
	ing, err := stDB.IngestStream(p)
	if err != nil {
		_ = stDB.Close()
		_ = os.Remove(stagingPath)
		_ = os.Remove(stagingPath + "-wal")
		_ = os.Remove(stagingPath + "-shm")
		_ = os.Remove(journalPath) // failed update: old db untouched, journal cleared
		return nil, fmt.Errorf("ingest failed (previous dataset preserved): %v", err)
	}
	// close staging DB fully before rename (flush WAL)
	if err := stDB.Close(); err != nil {
		return nil, err
	}
	// checkpoint WAL into the main file so the staged file is standalone
	if err := checkpointStaging(stagingPath); err != nil {
		return nil, err
	}

	journal.State = "staged"
	if err := writeJournal(journalPath, &journal); err != nil {
		return nil, err
	}

	// atomic swap: current → previous, staging → current
	_ = os.Remove(cfg.PreviousDBPath())
	_ = os.Remove(cfg.PreviousDBPath() + "-wal")
	_ = os.Remove(cfg.PreviousDBPath() + "-shm")
	if _, err := os.Stat(dbPath); err == nil {
		if err := os.Rename(dbPath, cfg.PreviousDBPath()); err != nil {
			return nil, err
		}
	}
	for _, suffix := range []string{"", "-wal", "-shm"} {
		if _, err := os.Stat(stagingPath + suffix); err == nil {
			if err := os.Rename(stagingPath+suffix, dbPath+suffix); err != nil {
				return nil, err
			}
		}
	}
	journal.State = "committed"
	_ = writeJournal(journalPath, &journal) // best-effort: journal is removed right after
	_ = os.Remove(journalPath)
	_ = os.Remove(dbPath + "-wal")
	_ = os.Remove(dbPath + "-shm")

	res := &Result{
		Action:               "updated",
		Source:               packPath,
		Before:               beforeSnap,
		After:                ing.ManifestSnapshot,
		DatasetVersion:       ing.ManifestVersion,
		NewObservations:      ing.NewObservations,
		ExistingObservations: ing.ExistingObservations,
		NewAssets:            ing.NewAssets,
		ManifestSHA256:       ing.ManifestSHA256,
	}
	_ = rec
	return res, nil
}

// readInstalledSnapshot returns the currently installed snapshot id ("" when
// no database exists yet).
func readInstalledSnapshot(dbPath string) string {
	beforeSnap := ""
	if db2, err := openReadOnly(dbPath); err == nil {
		_ = db2.QueryRow(`SELECT v FROM meta WHERE k='dataset.snapshot_id'`).Scan(&beforeSnap)
		_ = db2.Close()
	}
	return beforeSnap
}

// upToDateResult reports the no-op result when the configured source provides
// the already-installed snapshot.
func upToDateResult(dbPath string, p *packloader.Pack, packPath string) (*Result, bool) {
	if db2, err := openReadOnly(dbPath); err == nil {
		var snap string
		_ = db2.QueryRow(`SELECT v FROM meta WHERE k='dataset.snapshot_id'`).Scan(&snap)
		_ = db2.Close()
		if snap != "" && snap == p.Manifest.SnapshotID {
			return &Result{
				Action:         "up-to-date",
				Source:         packPath,
				After:          snap,
				DatasetVersion: p.Manifest.DatasetVersion,
				Note:           "configured source provides the already-installed snapshot",
			}, true
		}
	}
	return nil, false
}

// resolvePack resolves the effective pack source (overridePack, else the
// configured update.source) and opens/verifies it.  https sources are
// fetched with the S2-15/S2-17 https-only redirect policy.
func resolvePack(cfg *config.Config, overridePack string) (*packloader.Pack, string, error) {
	packPath := overridePack
	if packPath == "" {
		packPath = cfg.Update.Source
	}
	if packPath == "" {
		return nil, "", fmt.Errorf("no update source configured (run: gseer setup --pack <pack>)")
	}
	if strings.HasPrefix(packPath, "https://") {
		p, _, err := FetchPack(cfg)
		if err != nil {
			return nil, packPath, fmt.Errorf("pack verification failed: %v", err)
		}
		return p, packPath, nil
	}
	p, err := packloader.Open(packPath)
	if err != nil {
		return nil, packPath, fmt.Errorf("pack verification failed: %v", err)
	}
	return p, packPath, nil
}

// Recover finishes or discards an interrupted update based on the journal.
func Recover(cfg *config.Config) (*Result, error) {
	journalPath := cfg.JournalPath()
	// #nosec G304 -- journalPath is constructed from GSEER_HOME
	// (config.JournalPath), never from user-supplied input.
	b, err := os.ReadFile(journalPath)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	var j Journal
	if err := json.Unmarshal(b, &j); err != nil {
		_ = os.Remove(journalPath)
		return &Result{Action: "recovered", Note: "corrupt journal discarded"}, nil
	}
	dbPath := cfg.DBPath()
	switch j.State {
	case "staged":
		// staging fully ingested + verified: finish the swap
		if _, err := os.Stat(j.StagingPath); err != nil {
			_ = os.Remove(journalPath)
			return &Result{Action: "recovered", Note: "staged file missing; journal discarded"}, nil
		}
		_ = os.Remove(cfg.PreviousDBPath())
		_ = os.Remove(cfg.PreviousDBPath() + "-wal")
		_ = os.Remove(cfg.PreviousDBPath() + "-shm")
		if _, err := os.Stat(dbPath); err == nil {
			if err := os.Rename(dbPath, cfg.PreviousDBPath()); err != nil {
				return nil, err
			}
		}
		for _, suffix := range []string{"", "-wal", "-shm"} {
			if _, err := os.Stat(j.StagingPath + suffix); err == nil {
				if err := os.Rename(j.StagingPath+suffix, dbPath+suffix); err != nil {
					return nil, err
				}
			}
		}
		_ = os.Remove(journalPath)
		_ = os.Remove(dbPath + "-wal")
		_ = os.Remove(dbPath + "-shm")
		after := ""
		if db2, err := openReadOnly(dbPath); err == nil {
			_ = db2.QueryRow(`SELECT v FROM meta WHERE k='dataset.snapshot_id'`).Scan(&after)
			_ = db2.Close()
		}
		return &Result{Action: "recovered", Note: "interrupted update completed (staged state found on startup)",
			After: after}, nil
	default:
		// ingesting: incomplete → discard staging, keep old database
		_ = os.Remove(j.StagingPath)
		_ = os.Remove(j.StagingPath + "-wal")
		_ = os.Remove(j.StagingPath + "-shm")
		_ = os.Remove(journalPath)
		return &Result{Action: "recovered", Note: "incomplete update discarded; previous dataset preserved"}, nil
	}
}

// Rollback restores the previous database kept after the last update.
func Rollback(cfg *config.Config) (*Result, error) {
	dbPath := cfg.DBPath()
	prev := cfg.PreviousDBPath()
	if _, err := os.Stat(prev); err != nil {
		return nil, fmt.Errorf("no previous dataset to roll back to")
	}
	// verify the previous db opens and is sane
	db, err := sql.Open("sqlite", "file:"+prev+"?_pragma=busy_timeout(5000)")
	if err != nil {
		return nil, fmt.Errorf("previous dataset unusable: %v", err)
	}
	var snap string
	err = db.QueryRow(`SELECT v FROM meta WHERE k='dataset.snapshot_id'`).Scan(&snap)
	_ = db.Close()
	if err != nil {
		return nil, fmt.Errorf("previous dataset unusable: %v", err)
	}
	for _, suffix := range []string{"", "-wal", "-shm"} {
		if _, err := os.Stat(dbPath + suffix); err == nil {
			if err := os.Rename(dbPath+suffix, dbPath+suffix+".discarded"); err != nil {
				return nil, err
			}
		}
	}
	for _, suffix := range []string{"", "-wal", "-shm"} {
		if _, err := os.Stat(prev + suffix); err == nil {
			if err := os.Rename(prev+suffix, dbPath+suffix); err != nil {
				return nil, err
			}
		}
	}
	for _, suffix := range []string{"", "-wal", "-shm"} {
		_ = os.Remove(dbPath + suffix + ".discarded")
	}
	return &Result{Action: "rolled-back", After: snap,
		Note: "previous dataset restored as the active dataset"}, nil
}

// copyDatabase copies the current database file (after forcing a WAL
// checkpoint) so the staging database inherits all prior history.
func copyDatabase(src, dst string) error {
	c, err := sql.Open("sqlite", "file:"+src+"?_pragma=busy_timeout(5000)")
	if err != nil {
		return err
	}
	if _, err := c.Exec(`PRAGMA wal_checkpoint(TRUNCATE)`); err != nil {
		_ = c.Close()
		return err
	}
	var integrity string
	if err := c.QueryRow(`PRAGMA integrity_check`).Scan(&integrity); err != nil || integrity != "ok" {
		_ = c.Close()
		return fmt.Errorf("current database integrity: %s", integrity)
	}
	_ = c.Close()
	// #nosec G304 -- src/dst are database paths under GSEER_HOME
	// (config paths), never user-supplied input.
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer func() { _ = in.Close() }()
	// #nosec G304 -- see above: dst is the staging database path.
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	defer func() { _ = out.Close() }()
	if err := out.Chmod(0o600); err != nil {
		return err
	}
	_, err = io.Copy(out, in)
	return err
}

// checkpointStaging merges the staging WAL into the db file so the file is
// self-contained before the atomic rename.
func checkpointStaging(path string) error {
	db, err := sql.Open("sqlite", "file:"+path+"?_pragma=busy_timeout(5000)")
	if err != nil {
		return err
	}
	defer func() { _ = db.Close() }()
	_, err = db.Exec(`PRAGMA wal_checkpoint(TRUNCATE)`)
	return err
}

func openReadOnly(path string) (*sql.DB, error) {
	if _, err := os.Stat(path); err != nil {
		return nil, err
	}
	return sql.Open("sqlite", "file:"+path+"?_pragma=busy_timeout(5000)")
}

func openOrCreate(path string) (*storeDB, error) {
	return openStoreDB(path)
}

func writeJournal(path string, j *Journal) error {
	b, err := json.MarshalIndent(j, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	return os.WriteFile(path, append(b, '\n'), 0o600)
}

func nowRFC3339() string { return time.Now().UTC().Format("2006-01-02T15:04:05Z") }

func sha256hex(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}
