// Package doctor implements gseer doctor: meaningful, machine-readable
// diagnostics over the installation, configuration, storage, dataset
// integrity, index readiness, freshness, source connectivity and update
// readiness.
package doctor

import (
	"database/sql"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Lutfifakee-Project/gseer/internal/config"
	"github.com/Lutfifakee-Project/gseer/internal/httpsredirect"
	"github.com/Lutfifakee-Project/gseer/internal/store"
	"github.com/Lutfifakee-Project/gseer/internal/version"
)

// Status of one check.
type Status string

const (
	StatusOK   Status = "OK"
	StatusWarn Status = "WARN"
	StatusFail Status = "FAIL"
)

// Check is one diagnostic result.
type Check struct {
	Name    Status `json:"-"` // overwritten below, kept for structure
	Status  Status `json:"status"`
	ID      string `json:"id"`
	Summary string `json:"summary"`
	Detail  string `json:"detail,omitempty"`
}

// Report is the doctor output.
type Report struct {
	Binary   string  `json:"binary_version"`
	Home     string  `json:"home"`
	Checks   []Check `json:"checks"`
	Healthy  bool    `json:"healthy"`
	Warnings int     `json:"warnings"`
	Failures int     `json:"failures"`
}

// Run executes all checks. online=false skips network probes (air-gapped
// hosts): connectivity is then reported as WARN "skipped (offline)".
func Run(cfg *config.Config, online bool) (*Report, error) {
	rep := &Report{Binary: version.String(), Home: cfg.Home}
	add := func(id, summary, detail string, st Status) {
		rep.Checks = append(rep.Checks, Check{Name: st, Status: st, ID: id, Summary: summary, Detail: detail})
		switch st {
		case StatusFail:
			rep.Failures++
		case StatusWarn:
			rep.Warnings++
		}
	}

	// 1. installation: binary + home
	exe, err := os.Executable()
	if err != nil {
		add("installation", "binary resolution failed", err.Error(), StatusFail)
	} else {
		add("installation", "binary present", exe, StatusOK)
	}
	add("version", "product version", version.String(), StatusOK)

	// 2. config
	if cfg.Update.Source == "" {
		add("config", "config incomplete", "update.source not configured; run: gseer setup --pack <pack path>", StatusFail)
	} else {
		add("config", "config valid", "update.source = "+cfg.Update.Source, StatusOK)
	}

	// 3. storage connectivity
	dbPath := cfg.DBPath()
	if err := os.MkdirAll(filepath.Dir(dbPath), 0o700); err != nil {
		add("storage", "storage directory not writable", err.Error(), StatusFail)
	} else {
		if _, err := os.Stat(filepath.Dir(dbPath)); err == nil {
			add("storage", "storage directory ready", filepath.Dir(dbPath), StatusOK)
		}
	}

	// 4. dataset integrity: open db, check schema + meta + counts
	checkDataset(cfg, add)

	// 5. update source connectivity
	checkUpdateSource(cfg, online, add)

	// 6. update readiness: journal state
	if b, err := os.ReadFile(cfg.JournalPath()); err == nil {
		add("update-readiness", "interrupted update detected", fmt.Sprintf("journal %s present; it will be recovered or discarded on the next update", trimNewline(b)), StatusWarn)
	} else {
		add("update-readiness", "no pending update journal", "update mechanism ready", StatusOK)
	}

	rep.Healthy = rep.Failures == 0
	return rep, nil
}

func boolStatus(b bool) Status {
	if b {
		return StatusOK
	}
	return StatusFail
}

func hasPrefixHTTP(s string) bool {
	return len(s) >= 8 && (s[:8] == "https://" || (len(s) >= 7 && s[:7] == "http://"))
}

func trimNewline(b []byte) string {
	out := b
	if len(out) > 200 {
		out = out[:200]
	}
	return strings.TrimSpace(string(out))
}

// checkDataset opens the store, verifies the schema level and pack
// schema metadata, reports dataset counts, index readiness and freshness.
func checkDataset(cfg *config.Config, add func(id, summary, detail string, st Status)) {
	dbPath := cfg.DBPath()
	db, err := sql.Open("sqlite", "file:"+dbPath+"?_pragma=busy_timeout(5000)")
	if err != nil {
		add("dataset", "database cannot be opened", err.Error(), StatusFail)
		db = nil
	}
	if db != nil {
		defer func() { _ = db.Close() }()
		if err := db.Ping(); err != nil {
			add("dataset", "database ping failed", err.Error(), StatusFail)
		} else {
			var integrity string
			_ = db.QueryRow(`PRAGMA integrity_check`).Scan(&integrity)
			add("storage", "sqlite integrity", integrity, boolStatus(integrity == "ok"))

			var cur int
			_ = db.QueryRow(`SELECT COALESCE(MAX(version),0) FROM migrations`).Scan(&cur)
			// D-6 (ratified): the expected migration level is the store's
			// actual SchemaVersion, not a hardcoded number — the doctor must
			// stay correct after any migration is applied.
			if cur != store.SchemaVersion {
				add("schema", "schema migration level unexpected", fmt.Sprintf("found %d, expected %d", cur, store.SchemaVersion), StatusFail)
			} else {
				add("schema", "schema migration level current", fmt.Sprintf("level %d", cur), StatusOK)
			}
			// informational pack-schema line (Phase 1, D-ratified doctor
			// change): the manifest schema of the ingested pack; no flags or
			// exit-code change — output content is not part of the locked
			// CLI contract.
			var packSchema string
			_ = db.QueryRow(`SELECT v FROM meta WHERE k='dataset.pack_schema'`).Scan(&packSchema)
			if packSchema == "" {
				packSchema = "unknown (no pack ingested)"
			}
			add("pack-schema", "pack manifest schema", packSchema, StatusOK)

			var snap, ver, newest string
			var obsN, assetN int
			haveData := true
			if err := db.QueryRow(`SELECT v FROM meta WHERE k='dataset.snapshot_id'`).Scan(&snap); err != nil {
				haveData = false
			}
			_ = db.QueryRow(`SELECT v FROM meta WHERE k='dataset.version'`).Scan(&ver)
			_ = db.QueryRow(`SELECT v FROM meta WHERE k='dataset.freshness.newest'`).Scan(&newest)
			if !haveData {
				add("dataset", "no dataset ingested", "run: gseer setup --pack <pack path>", StatusFail)
			} else {
				_ = db.QueryRow(`SELECT COUNT(*) FROM observations`).Scan(&obsN)
				_ = db.QueryRow(`SELECT COUNT(*) FROM assets`).Scan(&assetN)
				var activeN int
				_ = db.QueryRow(`SELECT COUNT(*) FROM assets WHERE active=1`).Scan(&activeN)
				add("dataset", "dataset integrity", fmt.Sprintf("snapshot %s (dataset v%s): %d assets (%d active), %d observations",
					snap, ver, assetN, activeN, obsN), StatusOK)

				// index readiness: service ports index populated & query plan sane
				var sp int
				_ = db.QueryRow(`SELECT COUNT(*) FROM service_ports`).Scan(&sp)
				if sp == 0 {
					add("index", "service port index empty", "port searches will return nothing", StatusWarn)
				} else {
					add("index", "search indexes ready", fmt.Sprintf("%d service/port entries indexed", sp), StatusOK)
				}

				// freshness
				if newest != "" {
					t, err := time.Parse(time.RFC3339, newest)
					if err == nil {
						age := time.Since(t)
						days := int(age.Hours() / 24)
						if days > cfg.Update.FreshnessWarnDays {
							add("freshness", "dataset is stale", fmt.Sprintf("newest observation %s (%d days old; warn threshold %d days)", newest, days, cfg.Update.FreshnessWarnDays), StatusWarn)
						} else {
							add("freshness", "dataset fresh", fmt.Sprintf("newest observation %s (%d days old)", newest, days), StatusOK)
						}
					}
				}
			}
		}
	}
}

// checkUpdateSource verifies that the configured update source is usable:
// local paths are stat-ed; http(s) sources get an online HEAD probe with
// the same https-only redirect policy as the updater (S2-17). Early
// returns replace the former if/else-if chain.
func checkUpdateSource(cfg *config.Config, online bool, add func(id, summary, detail string, st Status)) {
	if cfg.Update.Source == "" {
		add("update-source", "source not configured", "", StatusFail)
		return
	}
	if !hasPrefixHTTP(cfg.Update.Source) {
		if _, err := os.Stat(cfg.Update.Source); err != nil {
			add("update-source", "source path missing", fmt.Sprintf("%s: %v", cfg.Update.Source, err), StatusFail)
		} else {
			add("update-source", "source path reachable", cfg.Update.Source, StatusOK)
		}
		return
	}
	if !online {
		add("update-source", "connectivity check skipped (offline mode)", cfg.Update.Source, StatusWarn)
		return
	}
	// S2-17: same https-only redirect policy as the updater — the
	// connectivity check must not follow a downgrade either.
	client := &http.Client{Timeout: 15 * time.Second, CheckRedirect: httpsredirect.Policy}
	req, err := http.NewRequest(http.MethodHead, cfg.Update.Source, nil)
	if err == nil {
		resp, err := client.Do(req)
		if err != nil {
			add("update-source", "source unreachable", err.Error(), StatusWarn)
		} else {
			_ = resp.Body.Close()
			st := StatusOK
			summary := fmt.Sprintf("source reachable (HTTP %d)", resp.StatusCode)
			if resp.StatusCode >= 400 {
				st = StatusWarn
				summary += " — unexpected status"
			}
			add("update-source", summary, cfg.Update.Source, st)
		}
	}
}
