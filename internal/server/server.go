// Package server implements the gseer daemon (P2-3a): a small HTTP server
// that keeps the dataset open for the process lifetime so every request
// skips the CLI's per-invocation costs (process start, DB open + page
// cache warm-up, ~200-300ms wall-clock) and answers in single-digit to
// low-double-digit milliseconds end-to-end.
//
// Endpoints:
//
//	GET /health                → dataset identity + uptime (JSON)
//	GET /search?q=...&limit=…  → same JSON shape as `gseer search --json`
//
// The daemon is read-only: it never writes the store, so it is safe to run
// alongside an update (SQLite serializes; ingest rewrites tables in one
// transaction).
package server

import (
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Lutfifakee-Project/gseer/internal/config"
	"github.com/Lutfifakee-Project/gseer/internal/engine"
	"github.com/Lutfifakee-Project/gseer/internal/store"
)

// Server holds the long-lived read-only dataset handle. The handle is
// RWMutex-guarded so a SIGHUP-triggered Reopen can swap the dataset after
// an update without dropping in-flight requests.
type Server struct {
	mu     sync.RWMutex
	db     *store.DB
	dbPath string
	cfg    *config.Config
	start  time.Time
}

// New opens the dataset once.
func New(dbPath string, cfg *config.Config) (*Server, error) {
	db, err := store.Open(dbPath)
	if err != nil {
		return nil, err
	}
	return &Server{db: db, dbPath: dbPath, cfg: cfg, start: time.Now()}, nil
}

// Close releases the dataset handle.
func (s *Server) Close() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.db != nil {
		_ = s.db.Close()
		s.db = nil
	}
}

// getDB returns the current dataset handle under a read lock.
func (s *Server) getDB() *store.DB {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.db
}

// Reopen closes and re-opens the dataset (P2-4c): `gseer update` rewrites
// the store in place, and the daemon picks the new snapshot up by swapping
// the handle atomically — in-flight requests finish on the old handle.
// On failure the old handle is kept (the daemon stays serving the previous
// snapshot) and the error is returned to the caller for logging.
func (s *Server) Reopen() error {
	s.mu.Lock()
	old := s.db
	db, err := store.Open(s.dbPath)
	if err != nil {
		s.mu.Unlock()
		return err
	}
	s.db = db
	s.start = time.Now()
	s.mu.Unlock()
	if old != nil {
		_ = old.Close()
	}
	return nil
}

func (s *Server) writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

type healthInfo struct {
	Status    string      `json:"status"`
	UptimeSec float64     `json:"uptime_sec"`
	Dataset   datasetMeta `json:"dataset"`
}

type datasetMeta struct {
	Version   string `json:"version"`
	Snapshot  string `json:"snapshot"`
	NewestObs string `json:"newest_observation"`
	Assets    string `json:"assets"`
	Ready     bool   `json:"ready"`
}

func (s *Server) meta() datasetMeta {
	db := s.getDB()
	var m datasetMeta
	if db == nil {
		return datasetMeta{}
	}
	_ = db.QueryRow(`SELECT v FROM meta WHERE k='dataset.version'`).Scan(&m.Version)
	_ = s.db.QueryRow(`SELECT v FROM meta WHERE k='dataset.snapshot_id'`).Scan(&m.Snapshot)
	_ = s.db.QueryRow(`SELECT v FROM meta WHERE k='dataset.freshness.newest'`).Scan(&m.NewestObs)
	_ = s.db.QueryRow(`SELECT v FROM meta WHERE k='dataset.assets'`).Scan(&m.Assets)
	m.Ready = m.Snapshot != ""
	return m
}

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		s.writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "GET only"})
		return
	}
	s.writeJSON(w, http.StatusOK, healthInfo{Status: "ok", UptimeSec: time.Since(s.start).Seconds(), Dataset: s.meta()})
}

func (s *Server) handleSearch(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		s.writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "GET only"})
		return
	}
	queryStr := strings.TrimSpace(r.URL.Query().Get("q"))
	if queryStr == "" {
		s.writeJSON(w, http.StatusBadRequest, map[string]string{"error": "missing q — try /search?q=port 443"})
		return
	}
	q, err := engine.ParseQuery(queryStr)
	if err != nil {
		s.writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	q.Limit = s.cfg.Search.Limit
	if v := r.URL.Query().Get("limit"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n <= 0 {
			s.writeJSON(w, http.StatusBadRequest, map[string]string{"error": "limit must be a positive integer"})
			return
		}
		q.Limit = n
	}
	if q.Limit > s.cfg.Search.MaxLimit {
		q.Limit = s.cfg.Search.MaxLimit
	}
	if v := r.URL.Query().Get("offset"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 0 {
			s.writeJSON(w, http.StatusBadRequest, map[string]string{"error": "offset must be a non-negative integer"})
			return
		}
		q.Offset = n
	}
	if r.URL.Query().Get("include_stale") == "true" {
		q.IncludeStale = true
	}
	db := s.getDB()
	if db == nil {
		s.writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "dataset handle unavailable"})
		return
	}
	start := time.Now()
	res, err := engine.Search(db, q)
	if err != nil {
		s.writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	res.DurationMS = float64(time.Since(start).Microseconds()) / 1000.0
	res.Dataset = s.datasetInfo()
	res.Query = queryStr
	s.writeJSON(w, http.StatusOK, res)
}

// datasetInfo mirrors the CLI's dataset block (meta table reads are cheap).
func (s *Server) datasetInfo() engine.DatasetInfo {
	db := s.getDB()
	var info engine.DatasetInfo
	if db == nil {
		return info
	}
	_ = db.QueryRow(`SELECT v FROM meta WHERE k='dataset.version'`).Scan(&info.Version)
	_ = db.QueryRow(`SELECT v FROM meta WHERE k='dataset.snapshot_id'`).Scan(&info.Snapshot)
	_ = db.QueryRow(`SELECT v FROM meta WHERE k='dataset.freshness.newest'`).Scan(&info.NewestObs)
	return info
}

// Handler builds the routed mux.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/health", s.handleHealth)
	mux.HandleFunc("/search", s.handleSearch)
	return mux
}
