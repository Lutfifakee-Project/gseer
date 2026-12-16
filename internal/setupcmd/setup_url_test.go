package setupcmd

// setup --pack <URL>: the remote path — the pack is fetched through the
// updater's https fetch policy, verified, installed, and the URL (not the
// temp file) is what gets recorded as update.source so later `gseer update`
// runs re-fetch the same source.

import (
	"archive/tar"
	"compress/gzip"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/BurntSushi/toml"

	"github.com/Lutfifakee-Project/gseer/internal/config"
	"github.com/Lutfifakee-Project/gseer/internal/testsupport"
	"github.com/Lutfifakee-Project/gseer/internal/updater"
)

// packArchive archives a pack directory into a .tar.gz (setupcmd-local
// helper; testsupport has no archive helper).
func packArchive(t *testing.T, dir string) string {
	t.Helper()
	out := filepath.Join(t.TempDir(), "pack.tar.gz")
	f, err := os.Create(out)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	gz := gzip.NewWriter(f)
	tw := tar.NewWriter(gz)
	werr := filepath.WalkDir(dir, func(p string, d fs.DirEntry, werr error) error {
		if werr != nil || d.IsDir() {
			return werr
		}
		rel, rerr := filepath.Rel(dir, p)
		if rerr != nil {
			return rerr
		}
		info, ierr := d.Info()
		if ierr != nil {
			return ierr
		}
		b, rerr := os.ReadFile(p)
		if rerr != nil {
			return rerr
		}
		hdr, herr := tar.FileInfoHeader(info, "")
		if herr != nil {
			return herr
		}
		hdr.Name = rel
		if herr := tw.WriteHeader(hdr); herr != nil {
			return herr
		}
		_, werr = tw.Write(b)
		return werr
	})
	if werr != nil {
		t.Fatal(werr)
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	return out
}

// setupPackServer serves a verified fixture pack as a .tar.gz download and
// swaps the updater fetch-client seam so the production https path trusts
// the test TLS server certificate.
func setupPackServer(t *testing.T) *httptest.Server {
	t.Helper()
	dir := t.TempDir()
	packDir, err := testsupport.WriteFixturePack(filepath.Join(dir, "pack"), "1.0.0", "snap-setup-url", []testsupport.Spec{
		{Type: "domain", Value: "example.com", Obs: []string{"2026-12-01T10:00:00Z"}},
		{Type: "domain", Value: "example.org", Obs: []string{"2026-12-01T10:00:00Z"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	body, err := os.ReadFile(packArchive(t, packDir))
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(body)
	}))
	t.Cleanup(srv.Close)
	orig := updater.SwapFetchClientForTest(func(time.Duration) *http.Client { return srv.Client() })
	t.Cleanup(func() { updater.RestoreFetchClientForTest(orig) })
	return srv
}

func TestSetupFromURL(t *testing.T) {
	srv := setupPackServer(t)
	home := t.TempDir()
	cfg := &config.Config{}
	if err := toml.Unmarshal([]byte("[update]\nsource = \"\"\ntimeout_seconds = 30\n"), cfg); err != nil {
		t.Fatal(err)
	}
	cfg.Home = home
	url := srv.URL + "/pack.tar.gz"
	res, err := Run(cfg, url, false)
	if err != nil {
		t.Fatalf("setup from URL: %v", err)
	}
	if !res.Ready {
		t.Fatalf("setup not ready: %+v", res)
	}
	// the URL — not a temp file — is recorded as the update source
	if res.PackPath != url {
		t.Fatalf("recorded source %q, want %q", res.PackPath, url)
	}
	b, err := os.ReadFile(filepath.Join(home, "config.toml"))
	if err != nil {
		t.Fatal(err)
	}
	if want := `source = "` + url + `"`; !containsLine(string(b), want) {
		t.Fatalf("config.toml must record the pack URL as update.source (want %q):\n%s", want, b)
	}
	if _, err := os.Stat(cfg.DBPath()); err != nil {
		t.Fatalf("database not installed: %v", err)
	}
	// a second setup against the RECORDED source (config re-read from disk,
	// exactly what the CLI does) is a no-op (already ready)
	cfg2, err := config.LoadForSetup(home)
	if err != nil {
		t.Fatalf("reload config: %v", err)
	}
	res2, err := Run(cfg2, "", false)
	if err != nil {
		t.Fatalf("second setup: %v", err)
	}
	if !res2.AlreadyReady || !res2.Ready {
		t.Fatalf("second setup must be already-ready: %+v", res2)
	}
}

func containsLine(s, want string) bool {
	start := 0
	for i := 0; i <= len(s); i++ {
		if i == len(s) || s[i] == '\n' {
			line := s[start:i]
			if len(line) > 0 && line[len(line)-1] == '\r' {
				line = line[:len(line)-1]
			}
			if line == want {
				return true
			}
			start = i + 1
		}
	}
	return false
}
