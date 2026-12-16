package updater

// FetchSource tests: the https URL path — download, full pack verification,
// honest refusals (non-200, plaintext-http downgrade). The production fetch
// client is system-trust; tests swap the newFetchClient seam for the
// httptest TLS server's client so the real https code path is exercised.

import (
	"archive/tar"
	"compress/gzip"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/BurntSushi/toml"

	"github.com/Lutfifakee-Project/gseer/internal/config"
	"github.com/Lutfifakee-Project/gseer/internal/testsupport"
)

// packTarGZ archives a fixture pack directory into a .tar.gz tarball path.
func packTarGZ(t *testing.T, dir string) string {
	t.Helper()
	out := filepath.Join(t.TempDir(), "pack.tar.gz")
	f, err := os.Create(out)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	gz := gzip.NewWriter(f)
	tw := tar.NewWriter(gz)
	err = filepath.Walk(dir, func(p string, fi os.FileInfo, werr error) error {
		if werr != nil || fi.IsDir() {
			return werr
		}
		rel, rerr := filepath.Rel(dir, p)
		if rerr != nil {
			return rerr
		}
		b, rerr := os.ReadFile(p)
		if rerr != nil {
			return rerr
		}
		hdr, herr := tar.FileInfoHeader(fi, "")
		if herr != nil {
			return herr
		}
		hdr.Name = rel
		if werr := tw.WriteHeader(hdr); werr != nil {
			return werr
		}
		_, werr = tw.Write(b)
		return werr
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	return out
}

func fetchTestCfg(src string) *config.Config {
	cfg := &config.Config{}
	if err := toml.Unmarshal([]byte("[update]\nsource = "+strconv.Quote(src)+"\ntimeout_seconds = 30\n"), cfg); err != nil {
		panic(err)
	}
	return cfg
}

func withTestClient(t *testing.T, srv *httptest.Server) {
	t.Helper()
	orig := newFetchClient
	newFetchClient = func(time.Duration) *http.Client { return srv.Client() }
	t.Cleanup(func() { newFetchClient = orig })
}

func TestFetchSourceHTTPSValidPack(t *testing.T) {
	dir := t.TempDir()
	packDir, err := testsupport.WriteFixturePack(filepath.Join(dir, "pack"), "1.0.0", "snap-fetch-1", []testsupport.Spec{
		{Type: "domain", Value: "example.com", Obs: []string{"2026-12-01T10:00:00Z"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	tarball := packTarGZ(t, packDir)
	body, err := os.ReadFile(tarball)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(body)
	}))
	defer srv.Close()
	withTestClient(t, srv)

	p, src, err := FetchSource(fetchTestCfg(srv.URL+"/pack.tar.gz"), srv.URL+"/pack.tar.gz")
	if err != nil {
		t.Fatalf("FetchSource: %v", err)
	}
	defer p.Close()
	if src != srv.URL+"/pack.tar.gz" {
		t.Fatalf("source recorded %q, want the URL", src)
	}
	if p.Manifest.SnapshotID != "snap-fetch-1" {
		t.Fatalf("snapshot %q, want snap-fetch-1 (full verification ran)", p.Manifest.SnapshotID)
	}
}

func TestFetchSourceHTTPSNon200(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "not found", http.StatusNotFound)
	}))
	defer srv.Close()
	withTestClient(t, srv)
	_, _, err := FetchSource(fetchTestCfg(srv.URL+"/missing.tar.gz"), srv.URL+"/missing.tar.gz")
	if err == nil || !strings.Contains(err.Error(), "HTTP 404") {
		t.Fatalf("non-200 must fail with the status code, got %v", err)
	}
}

func TestFetchSourcePlaintextRefused(t *testing.T) {
	// S2-15: a plain http:// URL is refused outright — packs have no
	// external trust anchor, so a plaintext fetch could be silently swapped.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer srv.Close()
	_, _, err := FetchSource(fetchTestCfg(srv.URL+"/pack.tar.gz"), srv.URL+"/pack.tar.gz")
	if err == nil || !strings.Contains(err.Error(), "must be a local path or https:// URL") {
		t.Fatalf("plaintext URL must be refused, got %v", err)
	}
}

func TestFetchSourceCorruptPackRefused(t *testing.T) {
	// a successful download that is not a valid pack must fail verification
	// (fail-closed), never install garbage
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("this is not a tarball"))
	}))
	defer srv.Close()
	withTestClient(t, srv)
	_, _, err := FetchSource(fetchTestCfg(srv.URL+"/pack.tar.gz"), srv.URL+"/pack.tar.gz")
	if err == nil {
		t.Fatal("corrupt pack must fail verification")
	}
}

func TestFetchPackUsesConfiguredSource(t *testing.T) {
	// FetchPack reads cfg.Update.Source — the recorded-source path
	dir := t.TempDir()
	packDir, err := testsupport.WriteFixturePack(filepath.Join(dir, "pack"), "1.0.0", "snap-fetch-2", []testsupport.Spec{
		{Type: "ip", Value: "192.0.2.1", Obs: []string{"2026-12-01T10:00:00Z"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	tarball := packTarGZ(t, packDir)
	body, err := os.ReadFile(tarball)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(body)
	}))
	defer srv.Close()
	withTestClient(t, srv)
	url := srv.URL + "/pack.tar.gz"
	p, _, err := FetchPack(fetchTestCfg(url))
	if err != nil {
		t.Fatalf("FetchPack: %v", err)
	}
	defer p.Close()
	if p.Manifest.SnapshotID != "snap-fetch-2" {
		t.Fatalf("snapshot %q, want snap-fetch-2", p.Manifest.SnapshotID)
	}
}
