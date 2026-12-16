package packloader

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"io"
	"strings"
	"testing"
)

// tarEntry builds a single-entry tar.gz stream and positions the reader on it.
func tarEntry(t *testing.T, content []byte) *tar.Reader {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	if err := tw.WriteHeader(&tar.Header{Name: "x.txt", Mode: 0o644, Size: int64(len(content))}); err != nil {
		t.Fatalf("tar header: %v", err)
	}
	if _, err := tw.Write(content); err != nil {
		t.Fatalf("tar body: %v", err)
	}
	if err := tw.Close(); err != nil {
		t.Fatalf("tar close: %v", err)
	}
	if err := gz.Close(); err != nil {
		t.Fatalf("gzip close: %v", err)
	}
	gr, err := gzip.NewReader(bytes.NewReader(buf.Bytes()))
	if err != nil {
		t.Fatalf("gzip reader: %v", err)
	}
	tr := tar.NewReader(gr)
	if _, err := tr.Next(); err != nil {
		t.Fatalf("tar next: %v", err)
	}
	return tr
}

// TestExtractEntryFailClosed pins the S2-16 remediation: over-cap entries are
// refused with a named error instead of being silently truncated to the cap;
// entries at or under the cap are accepted in full.
func TestExtractEntryFailClosed(t *testing.T) {
	const limit = 1024

	small := bytes.Repeat([]byte("a"), 512)
	var out bytes.Buffer
	if err := extractEntry(&out, tarEntry(t, small), limit, "x.txt"); err != nil {
		t.Fatalf("under-cap entry must be accepted, got %v", err)
	}
	if !bytes.Equal(out.Bytes(), small) {
		t.Fatal("under-cap round-trip mismatch")
	}

	exact := bytes.Repeat([]byte("b"), limit)
	out.Reset()
	if err := extractEntry(&out, tarEntry(t, exact), limit, "x.txt"); err != nil {
		t.Fatalf("exact-cap entry must be accepted, got %v", err)
	}
	if int64(out.Len()) != limit {
		t.Fatalf("exact-cap wrote %d bytes, want %d", out.Len(), limit)
	}

	big := bytes.Repeat([]byte("c"), limit+1)
	out.Reset()
	err := extractEntry(&out, tarEntry(t, big), limit, "x.txt")
	if err == nil || !strings.Contains(err.Error(), "exceeds size cap") {
		t.Fatalf("over-cap entry must fail closed with a named error, got %v", err)
	}
	if out.Len() != limit {
		t.Fatalf("over-cap must stop writing at the cap, wrote %d", out.Len())
	}
}

// TestExtractEntryTarAlignment pins the exact-cap alignment guarantee: after
// an entry of exactly the cap is accepted (probe read hit EOF without
// consuming), the tar reader must still land cleanly on the next entry.
func TestExtractEntryTarAlignment(t *testing.T) {
	const limit = 1024
	first := bytes.Repeat([]byte("b"), limit) // exactly the cap
	second := []byte("tail-entry-content")

	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for _, e := range []struct {
		name string
		data []byte
	}{{"first.txt", first}, {"second.txt", second}} {
		if err := tw.WriteHeader(&tar.Header{Name: e.name, Mode: 0o644, Size: int64(len(e.data))}); err != nil {
			t.Fatalf("header %s: %v", e.name, err)
		}
		if _, err := tw.Write(e.data); err != nil {
			t.Fatalf("body %s: %v", e.name, err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatalf("tar close: %v", err)
	}
	if err := gz.Close(); err != nil {
		t.Fatalf("gzip close: %v", err)
	}
	gr, err := gzip.NewReader(bytes.NewReader(buf.Bytes()))
	if err != nil {
		t.Fatalf("gzip reader: %v", err)
	}
	tr := tar.NewReader(gr)

	var out bytes.Buffer
	if _, err := tr.Next(); err != nil {
		t.Fatalf("first next: %v", err)
	}
	if err := extractEntry(&out, tr, limit, "first.txt"); err != nil {
		t.Fatalf("exact-cap first entry must be accepted, got %v", err)
	}
	if int64(out.Len()) != limit {
		t.Fatalf("first entry wrote %d bytes, want %d", out.Len(), limit)
	}

	h, err := tr.Next()
	if err != nil {
		t.Fatalf("second Next() after exact-cap extraction must succeed, got %v", err)
	}
	if h.Name != "second.txt" {
		t.Fatalf("second entry = %q, want second.txt", h.Name)
	}
	got, err := io.ReadAll(tr)
	if err != nil || !bytes.Equal(got, second) {
		t.Fatalf("second entry content mismatch (err=%v, got %d bytes)", err, len(got))
	}
}

// TestMaxFileBytesCoversRealPackEntries pins the cap ceiling: the pack
// v1.1.0 internal archive carries observations.jsonl ~1.27 GiB and
// assets.jsonl ~0.62 GiB — a cap below either refuses legitimate packs
// (found by release verification, 2026-12-10). Keep the ceiling >= 1.4 GiB.
func TestMaxFileBytesCoversRealPackEntries(t *testing.T) {
	if MaxFileBytes < 1_400_000_000 {
		t.Fatalf("MaxFileBytes=%d is below the 1.4 GiB floor for real pack entries", MaxFileBytes)
	}
}
