package httpsredirect

import (
	"net/http"
	"net/url"
	"strings"
	"testing"
)

// TestPolicyPinsS215 pins the hardened redirect policy: https targets only,
// default chain length (10), scheme-only error (no target URL leakage).
func TestPolicyPinsS215(t *testing.T) {
	reqHTTPS := &http.Request{URL: &url.URL{Scheme: "https", Host: "example.com"}}
	reqHTTP := &http.Request{URL: &url.URL{Scheme: "http", Host: "example.com"}}
	reqFTP := &http.Request{URL: &url.URL{Scheme: "ftp", Host: "example.com"}}
	cases := []struct {
		name    string
		target  *http.Request
		via     []*http.Request
		wantErr string
	}{
		{"https-target-ok", reqHTTPS, nil, ""},
		{"http-target-refused", reqHTTP, nil, `blocked non-https redirect to "http" scheme`},
		{"ftp-target-refused", reqFTP, nil, `blocked non-https redirect to "ftp" scheme`},
		{"chain-limit", reqHTTPS, make([]*http.Request, MaxRedirects), "stopped after 10 redirects"},
		{"chain-under-limit-ok", reqHTTPS, make([]*http.Request, MaxRedirects-1), ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := Policy(tc.target, tc.via)
			if tc.wantErr == "" {
				if err != nil {
					t.Fatalf("Policy(%v): want nil, got %v", tc.target.URL, err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("Policy(%v): want error containing %q, got %v", tc.target.URL, tc.wantErr, err)
			}
		})
	}
}
