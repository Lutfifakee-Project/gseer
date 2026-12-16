// Package httpsredirect holds the hardened redirect policy shared by the
// updater's pack download (S2-15) and doctor's connectivity check (S2-17):
// any redirect that would leave HTTPS is refused, so a compromised or
// misbehaving server cannot silently pull a fetch onto plaintext. Mirrors
// gseer-dataset internal/source.redirectPolicy (S2-2); the producer and
// consumer are separate Go modules, so the policy is intentionally
// duplicated here with tests of its own.
package httpsredirect

import (
	"fmt"
	"net/http"
)

// MaxRedirects bounds redirect chains, mirroring the net/http default so the
// policy changes only the scheme rule, not the chain length.
const MaxRedirects = 10

// Policy is an http.Client CheckRedirect implementation: https targets only,
// default chain length.
func Policy(req *http.Request, via []*http.Request) error {
	if len(via) >= MaxRedirects {
		return fmt.Errorf("stopped after %d redirects", MaxRedirects)
	}
	if req.URL.Scheme != "https" {
		return fmt.Errorf("blocked non-https redirect to %q scheme", req.URL.Scheme)
	}
	return nil
}
