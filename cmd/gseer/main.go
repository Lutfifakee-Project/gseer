// Command gseer is the public CLI of the GSEER Core product.
//
// Public contract (locked):
//
//	gseer -h | help          usage
//	gseer -v | --version     product version (the flag is the version surface;
//	                         there is deliberately NO `version` subcommand —
//	                         owner acceptance gate 3, contract regression
//	                         tests in cmd/gseer/contract_test.go)
//	gseer setup              real initial configuration + dataset init
//	gseer search 'QUERY'     asset intelligence search
//	gseer doctor             installation/storage/dataset/update diagnostics
//	gseer update             incremental dataset update (atomic, recoverable)
//
// Internal implementation commands are intentionally not exposed as public
// product features.
package main

import (
	"flag"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/Lutfifakee-Project/gseer/internal/config"
	"github.com/Lutfifakee-Project/gseer/internal/doctor"
	"github.com/Lutfifakee-Project/gseer/internal/engine"
	"net/http"

	"github.com/Lutfifakee-Project/gseer/internal/output"
	"github.com/Lutfifakee-Project/gseer/internal/server"
	"github.com/Lutfifakee-Project/gseer/internal/setupcmd"
	"github.com/Lutfifakee-Project/gseer/internal/store"
	"github.com/Lutfifakee-Project/gseer/internal/updater"
	"github.com/Lutfifakee-Project/gseer/internal/version"
)

func main() {
	args := os.Args[1:]
	if len(args) == 0 {
		usage()
		os.Exit(2)
	}
	switch args[0] {
	case "-h", "help", "--help":
		usage()
		return
	case "-v", "--version", "version", "v":
		fmt.Println(version.String())
		return
	case "dataset":
		cmdDataset(args[1:])
	case "setup":
		cmdSetup(args[1:])
	case "serve":
		cmdServe(args[1:])
	case "search":
		cmdSearch(args[1:])
	case "doctor":
		cmdDoctor(args[1:])
	case "update":
		cmdUpdate(args[1:])
	default:
		fmt.Fprintf(os.Stderr, "gseer: unknown command %q\n\n", args[0])
		usage()
		os.Exit(2)
	}
}

// cmdDataset is the dataset subcommand: only --update is supported (the
// atomic pack update through the same updater the update command uses).
// Anything else is an invalid invocation (exit 2).
func cmdDataset(args []string) {
	if len(args) != 1 || args[0] != "--update" {
		fmt.Fprintln(os.Stderr, "gseer: dataset supports only --update")
		usage()
		os.Exit(2)
	}
	cmdUpdate(nil)
}

func usage() {
	fmt.Fprint(os.Stderr, `gseer — asset intelligence search (GSEER Core)

Usage:
  gseer -h | help                    show this help
  gseer -v | --version | version | v show version
  gseer setup [--pack PATH|URL] [--force] [--json]
                                     init + dataset; fresh install: no --pack
                                     = the canonical living-dataset URL
  gseer search 'QUERY' [flags]       search the accepted dataset
  gseer doctor [--json]              installation and dataset diagnostics
  gseer update [--pack PATH] [--rollback] [--json]
                                     atomic dataset update / recovery / rollback
  gseer dataset --update             dataset pack update (same atomic updater)

Search query language:
  ip 192.0.2.1            exact IP
  cidr 192.0.2.0/24       exact CIDR block
  net 192.0.2.25          CIDR blocks containing this address
  domain example.com      exact domain
  domain *.example.com    base domain and all subdomains
  domain ~pattern         domains containing pattern
  port 443                services registered on port 443
  service https           services by name (substring unless --exact)
  <bare value>            smart match: exact value, domain suffix, service name
Fingerprint fields (B-P7 search-intelligence; both "field value" and
  "field=value" syntaxes):
  app=wordpress           application fingerprint (fingerprint-first; falls
                          back to service-name matching unless --exact)
  product=nginx           product fingerprint (strict)
  version=6.4.2           version (semver prefix: 6.4 matches 6.4.2)
  protocol=https          observed protocol (attrs + service ports)
  hostname=example.com    alias for domain
  status=active           active | inactive | stale
Filters (query or flags):
  type:<t> source:<name> country:<CC> | --type --source --country
  --include-stale         include assets unseen in the latest snapshot
  --history               observation history of matched assets
  --after T --before T    observation time window (RFC3339) with --history
Flags:
  --limit N --offset N    pagination (stable ordering: type, value)
  --json                  machine-readable output
  --exact                 exact service name match

Workflow: INSTALL → VERIFY VERSION → SETUP → DOCTOR → SEARCH → UPDATE
`)
}

func die(format string, args ...any) {
	fmt.Fprintf(os.Stderr, "gseer: "+format+"\n", args...)
	os.Exit(1)
}

// homeAndConfig resolves the config from env/flags.
func homeAndConfig() (*config.Config, error) {
	home := config.DefaultHome()
	cfg, err := config.Load(home)
	if err != nil {
		return nil, err
	}
	return cfg, nil
}

func cmdSetup(argv []string) {
	fs := flag.NewFlagSet("setup", flag.ExitOnError)
	pack := fs.String("pack", "", "dataset pack path (directory or .pack.tar.gz)")
	force := fs.Bool("force", false, "re-apply the pack even if the snapshot matches")
	jsonOut := fs.Bool("json", false, "machine-readable output")
	_ = fs.Parse(argv)

	home := config.DefaultHome()
	cfg, err := config.LoadForSetup(home)
	if err != nil {
		die("%v", err)
	}
	res, err := setupcmd.Run(cfg, *pack, *force)
	if err != nil {
		if *jsonOut {
			_ = output.PrintSetup(map[string]any{"ready": false, "error": err.Error()}, true)
		} else {
			die("setup failed: %v", err)
		}
		os.Exit(1)
	}
	_ = output.PrintSetup(res, *jsonOut)
	if !*jsonOut {
		fmt.Println("\nsetup complete — run 'gseer doctor' to verify, then 'gseer search'.")
	}
}

func cmdSearch(argv []string) {
	fs := flag.NewFlagSet("search", flag.ExitOnError)
	limit := fs.Int("limit", 0, "max results (default from config)")
	offset := fs.Int("offset", 0, "result offset")
	jsonOut := fs.Bool("json", false, "machine-readable output")
	includeStale := fs.Bool("include-stale", false, "include stale/inactive assets")
	history := fs.Bool("history", false, "show observation history of matched assets")
	exact := fs.Bool("exact", false, "exact service name match")
	typ := fs.String("type", "", "filter by asset type (ip|cidr|domain|service)")
	src := fs.String("source", "", "filter by source name")
	country := fs.String("country", "", "filter by ISO-3166 country code")
	after := fs.String("after", "", "observation time filter >= (RFC3339, with --history)")
	before := fs.String("before", "", "observation time filter <= (RFC3339, with --history)")

	// parse flags in any position: consume flags, collect positional tokens
	// as the query (e.g. `gseer search 'port 443' --json`)
	rest := argv
	var queryParts []string
	for {
		_ = fs.Parse(rest)
		if fs.NArg() == 0 {
			break
		}
		queryParts = append(queryParts, fs.Arg(0))
		rest = fs.Args()[1:]
	}
	queryStr := strings.Join(queryParts, " ")
	if strings.TrimSpace(queryStr) == "" {
		die("empty query — try: gseer search 'port 443' or 'gseer help'")
	}

	cfg, err := homeAndConfig()
	if err != nil {
		die("%v", err)
	}
	q, err := engine.ParseQuery(queryStr)
	if err != nil {
		die("%v", err)
	}
	q.Limit = cfg.Search.Limit
	if *limit > 0 {
		q.Limit = *limit
	}
	if q.Limit > cfg.Search.MaxLimit {
		q.Limit = cfg.Search.MaxLimit
	}
	q.Offset = *offset
	q.IncludeStale = *includeStale
	q.History = *history
	q.Exact = *exact
	// Query-syntax filters (type: service:, country: CC …) are set by
	// ParseQuery; a --type/--source/--country flag must override them only
	// when explicitly passed, otherwise the flag default wipes the query term.
	setFlag := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { setFlag[f.Name] = true })
	if setFlag["type"] {
		q.Type = strings.ToLower(*typ)
	}
	if setFlag["source"] {
		q.Source = *src
	}
	if setFlag["country"] {
		q.Country = strings.ToUpper(*country)
	}
	q.After = *after
	q.Before = *before

	dbPath := cfg.DBPath()
	if _, err := os.Stat(dbPath); err != nil {
		die("no dataset installed — run: gseer setup --pack <pack path>")
	}
	db, err := store.Open(dbPath)
	if err != nil {
		die("%v", err)
	}
	defer func() { _ = db.Close() }()

	start := time.Now()
	res, err := engine.Search(db, q)
	if err != nil {
		die("%v", err)
	}
	res.DurationMS = float64(time.Since(start).Microseconds()) / 1000.0
	res.Dataset = datasetInfo(db)
	res.Query = queryStr

	if err := output.PrintResult(res, *jsonOut); err != nil {
		die("%v", err)
	}
}

// cmdServe runs the read-only HTTP daemon (P2-3a): the dataset stays open
// for the process lifetime so requests skip per-invocation CLI costs.
func cmdServe(argv []string) {
	fs := flag.NewFlagSet("serve", flag.ExitOnError)
	addr := fs.String("addr", "127.0.0.1:8407", "listen address")
	_ = fs.Parse(argv)

	cfg, err := homeAndConfig()
	if err != nil {
		die("%v", err)
	}
	dbPath := cfg.DBPath()
	if _, err := os.Stat(dbPath); err != nil {
		die("no dataset installed — run: gseer setup --pack <pack path>")
	}
	srv, err := server.New(dbPath, cfg)
	if err != nil {
		die("%v", err)
	}
	defer srv.Close()
	// P2-4c: SIGHUP re-opens the dataset after an update (atomic handle
	// swap; in-flight requests finish on the old handle). Flow:
	//   gseer update && kill -HUP <serve pid>
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGHUP)
	go func() {
		for range sigCh {
			if err := srv.Reopen(); err != nil {
				fmt.Fprintf(os.Stderr, "gseer serve: reopen failed (serving previous snapshot): %v\n", err)
				continue
			}
			fmt.Fprintf(os.Stderr, "gseer serve: dataset reopened after SIGHUP\n")
		}
	}()
	fmt.Fprintf(os.Stderr, "gseer serve: %s listening on http://%s (GET /search?q=..., GET /health; SIGHUP re-opens after update)\n", dbPath, *addr)
	// Explicit server timeouts (gosec G114): a slow client must not hold a
	// connection open indefinitely; the handler itself only reads the query
	// string, so conservative defaults are safe.
	hs := &http.Server{
		Addr:              *addr,
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       120 * time.Second,
	}
	if err := hs.ListenAndServe(); err != nil {
		die("%v", err)
	}
}

func datasetInfo(db *store.DB) engine.DatasetInfo {
	var info engine.DatasetInfo
	_ = db.QueryRow(`SELECT v FROM meta WHERE k='dataset.version'`).Scan(&info.Version)
	_ = db.QueryRow(`SELECT v FROM meta WHERE k='dataset.snapshot_id'`).Scan(&info.Snapshot)
	_ = db.QueryRow(`SELECT v FROM meta WHERE k='dataset.freshness.newest'`).Scan(&info.NewestObs)
	return info
}

func cmdDoctor(argv []string) {
	fs := flag.NewFlagSet("doctor", flag.ExitOnError)
	jsonOut := fs.Bool("json", false, "machine-readable output")
	offline := fs.Bool("offline", false, "skip network connectivity probes")
	_ = fs.Parse(argv)

	cfg, err := homeAndConfig()
	if err != nil {
		rep := &doctor.Report{Home: config.DefaultHome(), Checks: []doctor.Check{
			{Status: doctor.StatusFail, ID: "config", Summary: err.Error()},
		}, Failures: 1}
		_ = output.PrintDoctor(rep, *jsonOut)
		os.Exit(1)
	}
	rep, err := doctor.Run(cfg, !*offline)
	if err != nil {
		die("%v", err)
	}
	_ = output.PrintDoctor(rep, *jsonOut)
	if !rep.Healthy {
		os.Exit(1)
	}
}

func cmdUpdate(argv []string) {
	fs := flag.NewFlagSet("update", flag.ExitOnError)
	pack := fs.String("pack", "", "override update source for this run")
	rollback := fs.Bool("rollback", false, "restore the previous dataset after the last update")
	jsonOut := fs.Bool("json", false, "machine-readable output")
	_ = fs.Parse(argv)

	cfg, err := homeAndConfig()
	if err != nil {
		die("%v", err)
	}
	if *rollback {
		res, err := updater.Rollback(cfg)
		if err != nil {
			if *jsonOut {
				_ = output.PrintUpdate(map[string]any{"action": "rollback-failed", "error": err.Error()}, true)
			} else {
				die("%v", err)
			}
			os.Exit(1)
		}
		_ = output.PrintUpdate(res, *jsonOut)
		return
	}
	res, err := updater.Update(cfg, *pack)
	if err != nil {
		if *jsonOut {
			_ = output.PrintUpdate(map[string]any{"action": "update-failed", "error": err.Error()}, true)
		} else {
			die("%v", err)
		}
		os.Exit(1)
	}
	_ = output.PrintUpdate(res, *jsonOut)
}
