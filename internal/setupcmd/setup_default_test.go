package setupcmd

import "testing"

// Owner decision 2026-12-17: the user journey is install → setup → ready
// with no flags. A bare setup on a fresh machine (no --pack, no configured
// update.source) must target the canonical living-dataset URL; explicit
// --pack and an existing configured source keep precedence.
func TestResolvePackSourcePrecedence(t *testing.T) {
	cases := []struct {
		name     string
		arg      string
		src      string
		want     string
		wantDflt bool
	}{
		{"fresh machine defaults to canonical URL", "", "", DefaultDatasetURL, true},
		{"configured source is reused", "", "https://mirror.example.invalid/pack.tar.gz", "https://mirror.example.invalid/pack.tar.gz", false},
		{"explicit arg wins over configured source", "/tmp/pack.tar.gz", "https://mirror.example.invalid/pack.tar.gz", "/tmp/pack.tar.gz", false},
		{"explicit arg only", "/tmp/pack.tar.gz", "", "/tmp/pack.tar.gz", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, dflt := resolvePackSource(tc.arg, tc.src)
			if got != tc.want || dflt != tc.wantDflt {
				t.Fatalf("resolvePackSource(%q, %q) = (%q, %v), want (%q, %v)",
					tc.arg, tc.src, got, dflt, tc.want, tc.wantDflt)
			}
		})
	}
}

// The default URL is a contract pin: it must be the gseer-dataset
// releases/latest/download pack — https, canonical repo path. README.md,
// bootstrap.sh and the setup fetch-error hint all quote the same string.
func TestDefaultDatasetURLPin(t *testing.T) {
	const want = "https://github.com/Lutfifakee-Project/gseer-dataset/releases/latest/download/pack.tar.gz"
	if DefaultDatasetURL != want {
		t.Fatalf("DefaultDatasetURL = %q, want %q", DefaultDatasetURL, want)
	}
}
