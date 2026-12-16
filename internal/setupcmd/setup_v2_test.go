package setupcmd

// Security regression tests for G703 triage of writeSourceIntoConfig
// (setup.go): the value written into the `source = "…"` config line must
// never be able to inject additional TOML directives, and the file must be
// left untouched when a malicious value is rejected.

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const testConfig = `# gseer config
[update]
source = "old-pack"

[general]
quiet = false
`

func writeTestConfig(t *testing.T) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "config.toml")
	if err := os.WriteFile(p, []byte(testConfig), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestValidateSourceValueRejectsInjection(t *testing.T) {
	bad := []string{
		`x"`,
		"a\nbad = 1",
		"a\r\n[update]\nsource = \"evil\"",
		"tab\there",
		`back\slash`,
		`"`,
		"",
		"nul\x00byte",
		"del\x7fchar",
	}
	for _, v := range bad {
		if err := validateSourceValue(v); err == nil {
			t.Errorf("validateSourceValue(%q) = nil, want error", v)
		}
	}
}

func TestValidateSourceValueAcceptsRegularPaths(t *testing.T) {
	good := []string{
		"/opt/gseer/packs/v1.0.0",
		"packs/snap-20261208T140300Z",
		"/var/lib/gseer/dataset/releases/v1.0.0/pack",
	}
	for _, v := range good {
		if err := validateSourceValue(v); err != nil {
			t.Errorf("validateSourceValue(%q) = %v, want nil", v, err)
		}
	}
}

func TestWriteSourceIntoConfigRejectsInjectionKeepsFile(t *testing.T) {
	p := writeTestConfig(t)
	before, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	evil := `x"
evil = "owned`
	if err := writeSourceIntoConfig(p, evil); err == nil {
		t.Fatal("writeSourceIntoConfig accepted an injection value, want error")
	}
	after, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	if string(before) != string(after) {
		t.Fatalf("config file was modified on rejected value:\nbefore:\n%s\nafter:\n%s", before, after)
	}
}

func TestWriteSourceIntoConfigValidValue(t *testing.T) {
	p := writeTestConfig(t)
	want := "/opt/gseer/packs/v1.0.0"
	if err := writeSourceIntoConfig(p, want); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), `source = "`+want+`"`) {
		t.Fatalf("config does not contain the new source line:\n%s", b)
	}
	if strings.Contains(string(b), `"old-pack"`) {
		t.Fatalf("old source value still present:\n%s", b)
	}
	// other directives must survive
	if !strings.Contains(string(b), "quiet = false") {
		t.Fatalf("unrelated config content lost:\n%s", b)
	}
}
