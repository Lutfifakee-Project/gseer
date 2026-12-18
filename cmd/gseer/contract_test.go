// Contract regression tests for the public CLI of GSEER Core
// (owner acceptance gate 3, 2026-12-07).
//
// Locked public contract: the version surface is the flag pair
// `-v` / `--version` ONLY. The bare `version` subcommand is deliberately
// NOT part of the contract (unlike the Dataset CLI, which keeps its own
// three-form contract). These tests execute the real binary at the process
// boundary so the dispatch, exit codes and help text are all covered.
package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

var binPath string

func TestMain(m *testing.M) {
	dir, err := os.MkdirTemp("", "gseer-contract-*")
	if err != nil {
		panic(err)
	}
	binPath = filepath.Join(dir, "gseer")
	build := exec.Command("go", "build", "-trimpath", "-o", binPath, ".")
	if out, err := build.CombinedOutput(); err != nil {
		os.Stderr.Write(out)
		os.Exit(1)
	}
	code := m.Run()
	os.RemoveAll(dir)
	os.Exit(code)
}

func runCLI(t *testing.T, arg string) (string, int) {
	t.Helper()
	cmd := exec.Command(binPath, arg)
	var out strings.Builder
	cmd.Stdout = &out
	cmd.Stderr = &out
	err := cmd.Run()
	code := 0
	if err != nil {
		e, ok := err.(*exec.ExitError)
		if !ok {
			t.Fatalf("run %s: %v", arg, err)
		}
		code = e.ExitCode()
	}
	return out.String(), code
}

// The flag surface must keep working, identically, on both forms. The
// version literal evolves with releases (v0.4.4 = workflow version locks
// derived from version.go — no hardcoded release numbers left in CI).
func TestVersionFlagSurface(t *testing.T) {
	v, rc := runCLI(t, "-v")
	if rc != 0 {
		t.Fatalf("-v: exit %d, want 0 (out: %s)", rc, v)
	}
	if !strings.HasPrefix(v, "gseer 0.4.4") {
		t.Fatalf("-v: unexpected version line %q", v)
	}
	vv, rc := runCLI(t, "--version")
	if rc != 0 {
		t.Fatalf("--version: exit %d, want 0 (out: %s)", rc, vv)
	}
	if v != vv {
		t.Fatalf("-v and --version disagree:\n%q\n%q", v, vv)
	}
}

// P2-0 (B-P7 restoration): the `version`/`v` subcommand is IN the contract
// now — the 2026-12-07 rejection pin is reversed by the owner-approved
// spec §4.1 and the shipped R3 binary behavior (the pin evolves with it).
func TestVersionSubcommandAccepted(t *testing.T) {
	out, rc := runCLI(t, "version")
	if rc != 0 {
		t.Fatalf("version: exit %d, want 0 (out: %s)", rc, out)
	}
	if !strings.HasPrefix(out, "gseer 0.4.4") {
		t.Fatalf("version: unexpected version line %q", out)
	}
	outV, rc := runCLI(t, "v")
	if rc != 0 || outV != out {
		t.Fatalf("v: exit %d, want 0 with the same line (out: %q vs %q)", rc, outV, out)
	}
}

// The help text must advertise the version subcommand AND the B-P7
// fingerprint query language + the dataset command.
func TestHelpAdvertisesVersionSubcommand(t *testing.T) {
	usage, rc := runCLI(t, "-h")
	if rc != 0 {
		t.Fatalf("-h: exit %d, want 0 (out: %s)", rc, usage)
	}
	if !strings.Contains(usage, "-v | --version | version | v") {
		t.Fatalf("-h: usage must document the version subcommand surface: %q", usage)
	}
	if !strings.Contains(usage, "gseer dataset --update") {
		t.Fatalf("-h: usage must document the dataset command: %q", usage)
	}
	for _, want := range []string{"app=wordpress", "product=nginx", "version=6.4.2", "protocol=https", "hostname=example.com", "status=active"} {
		if !strings.Contains(usage, want) {
			t.Fatalf("-h: usage must document the fingerprint field %q: %q", want, usage)
		}
	}
	_, rc = runCLI(t, "help")
	if rc != 0 {
		t.Fatalf("help: exit %d, want 0", rc)
	}
}

// The rejection path we rely on for `version` is the generic unknown-command
// handler — keep it covered so a dispatch regression cannot silently open a
// different hole.
func TestUnknownCommandRejected(t *testing.T) {
	out, rc := runCLI(t, "bogus-cmd")
	if rc != 2 {
		t.Fatalf("bogus-cmd: exit %d, want 2 (out: %s)", rc, out)
	}
	if !strings.Contains(out, `unknown command "bogus-cmd"`) {
		t.Fatalf("bogus-cmd: missing diagnostic, got %q", out)
	}
}
