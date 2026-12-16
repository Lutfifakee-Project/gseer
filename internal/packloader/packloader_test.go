package packloader

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/Lutfifakee-Project/gseer/internal/testsupport"
)

func TestOpenFixturePackAndVerify(t *testing.T) {
	dir := t.TempDir()
	specs := []testsupport.Spec{
		{Type: "ip", Value: "192.0.2.1"},
		{Type: "domain", Value: "example.com"},
		{Type: "service", Value: "https", Attrs: map[string]any{"protocol": "tcp", "port": 443}},
		{Type: "cidr", Value: "198.51.100.0/24"},
	}
	packPath, err := testsupport.WriteFixturePack(filepath.Join(dir, "pack"), "1.0.0", "snap-test-1", specs)
	if err != nil {
		t.Fatal(err)
	}
	p, err := Open(packPath)
	if err != nil {
		t.Fatalf("open verified pack: %v", err)
	}
	defer p.Close()
	if p.Manifest.SnapshotID != "snap-test-1" || p.Manifest.DatasetVersion != "1.0.0" {
		t.Fatalf("manifest identity wrong: %+v", p.Manifest)
	}
	if p.Manifest.Counts.Assets != 4 || p.Manifest.Counts.Observations != 4 {
		t.Fatalf("counts wrong: %+v", p.Manifest.Counts)
	}
}

func TestOpenRejectsTamperedPack(t *testing.T) {
	dir := t.TempDir()
	packPath, err := testsupport.WriteFixturePack(filepath.Join(dir, "pack"), "1.0.0", "snap-t", []testsupport.Spec{
		{Type: "ip", Value: "192.0.2.1"},
	})
	if err != nil {
		t.Fatal(err)
	}
	obsPath := filepath.Join(packPath, "observations.jsonl")
	b, _ := os.ReadFile(obsPath)
	b[len(b)-5] ^= 0x01
	os.WriteFile(obsPath, b, 0o644)
	if _, err := Open(packPath); err == nil {
		t.Fatal("tampered pack accepted")
	}
}

func TestOpenRejectsUnsafeArchive(t *testing.T) {
	// build an archive with a traversal entry and confirm rejection
	dir := t.TempDir()
	evil := filepath.Join(dir, "evil.tar.gz")
	if err := writeTraversalArchive(evil); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(evil); err == nil {
		t.Fatal("traversal archive accepted")
	}
}
