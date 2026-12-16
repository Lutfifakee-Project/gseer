package setupcmd

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/Lutfifakee-Project/gseer/internal/config"
	"github.com/Lutfifakee-Project/gseer/internal/doctor"
	"github.com/Lutfifakee-Project/gseer/internal/testsupport"
)

// readRecordedSource extracts the update.source value from the home's
// config.toml — the exact string doctor and the updater will later resolve.
func readRecordedSource(t *testing.T, home string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(home, "config.toml"))
	if err != nil {
		t.Fatalf("read config: %v", err)
	}
	re := regexp.MustCompile(`(?m)^\s*source\s*=\s*"([^"]*)"\s*$`)
	m := re.FindStringSubmatch(string(b))
	if m == nil {
		t.Fatalf("config has no update.source line:\n%s", b)
	}
	return m[1]
}

func pathSpecs() []testsupport.Spec {
	return []testsupport.Spec{
		{Type: "ip", Value: "192.0.2.41"},
	}
}

// Regression (release blocker 2026-12-11): setup recorded a relative --pack
// verbatim; doctor later rejected it ("source path missing") when run from a
// different working directory. Setup must record the ABSOLUTE path, and a
// setup → doctor sequence must be healthy with no manual config edit.
func TestSetupRecordsAbsolutePathForRelativePack(t *testing.T) {
	root := t.TempDir()
	home := filepath.Join(root, "home")
	cwd := filepath.Join(root, "cwd")
	if err := os.MkdirAll(cwd, 0o700); err != nil {
		t.Fatal(err)
	}
	packDir := filepath.Join(root, "packs", "fixture")
	if _, err := testsupport.WriteFixturePack(packDir, "1.0.0", "snap-rel", pathSpecs()); err != nil {
		t.Fatal(err)
	}

	t.Chdir(cwd) // --pack is relative to THIS directory, not to home
	cfg := &config.Config{Home: home}
	res, err := Run(cfg, "../packs/fixture", false)
	if err != nil {
		t.Fatalf("setup: %v", err)
	}
	if !res.Ready {
		t.Fatalf("setup not ready: %+v", res)
	}

	recorded := readRecordedSource(t, home)
	if !filepath.IsAbs(recorded) {
		t.Fatalf("update.source still relative: %q", recorded)
	}
	if want := packDir; recorded != want {
		t.Fatalf("update.source = %q, want %q", recorded, want)
	}
	if _, err := os.Stat(recorded); err != nil {
		t.Fatalf("recorded source does not exist: %v", err)
	}
	if res.PackPath != recorded {
		t.Fatalf("result pack_path %q != recorded %q", res.PackPath, recorded)
	}

	// setup → doctor, tanpa modifikasi konfigurasi manual
	lcfg, err := config.Load(home)
	if err != nil {
		t.Fatalf("load config: %v", err)
	}
	rep, err := doctor.Run(lcfg, false)
	if err != nil {
		t.Fatalf("doctor: %v", err)
	}
	if !rep.Healthy {
		t.Fatalf("doctor unhealthy after relative-path setup: %+v", rep)
	}
}

// An absolute pack path must be recorded verbatim (already cwd-independent).
func TestSetupRecordsAbsolutePackUnchanged(t *testing.T) {
	root := t.TempDir()
	home := filepath.Join(root, "home")
	packDir, err := testsupport.WriteFixturePack(filepath.Join(root, "pack"), "1.0.0", "snap-abs", pathSpecs())
	if err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{Home: home}
	if _, err := Run(cfg, packDir, false); err != nil {
		t.Fatalf("setup: %v", err)
	}
	if recorded := readRecordedSource(t, home); recorded != packDir {
		t.Fatalf("update.source = %q, want verbatim %q", recorded, packDir)
	}
}

// Remote sources must pass through the normalizer untouched — the doctor
// connectivity check and the updater consume http(s) URLs as-is.
func TestNormalizeSourcePathPassthroughURLs(t *testing.T) {
	cwd, _ := os.Getwd()
	cases := []struct{ in, want string }{
		{"../packs/fixture", filepath.Join(cwd, "..", "packs", "fixture")},
		{"/abs/pack.tar.gz", "/abs/pack.tar.gz"},
		{"https://example.com/gseer-dataset-pack-v1.1.0-public.tar.gz", "https://example.com/gseer-dataset-pack-v1.1.0-public.tar.gz"},
		{"http://mirror.example/pack.tar.gz", "http://mirror.example/pack.tar.gz"},
	}
	for _, c := range cases {
		got, err := normalizeSourcePath(c.in)
		if err != nil {
			t.Fatalf("normalize %q: %v", c.in, err)
		}
		if got != c.want {
			t.Fatalf("normalize %q = %q, want %q", c.in, got, c.want)
		}
	}
	if !isRemoteSource("https://example.com/p.tar.gz") || !isRemoteSource("http://example.com/p.tar.gz") {
		t.Fatal("isRemoteSource misses http(s) URLs")
	}
	if isRemoteSource("/abs/pack.tar.gz") || isRemoteSource("./pack.tar.gz") {
		t.Fatal("isRemoteSource misclassifies local paths")
	}
}

// A pre-configured https update.source with no --pack keeps failing at pack
// verification (packloader is local-only), but the URL must surface UNCHANGED
// in the error — proof the normalizer never mangles remote sources.
func TestSetupPreservesHTTPSSourceInVerificationFailure(t *testing.T) {
	home := t.TempDir()
	cfg := &config.Config{Home: home}
	cfg.Update.Source = "https://example.com/pack.tar.gz"
	_, err := Run(cfg, "", false)
	if err == nil {
		t.Fatal("setup should fail: packloader cannot open a remote source")
	}
	if !strings.Contains(err.Error(), "https://example.com/pack.tar.gz") {
		t.Fatalf("error lost the https source: %v", err)
	}
}
