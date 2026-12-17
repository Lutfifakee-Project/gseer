// Package version holds the locked product identity of GSEER Core.
package version

import "runtime"

// Product identity — locked by the release contract. Do not change without
// owner approval.
const (
	Product         = "gseer"
	Version         = "0.4.3"
	DatasetContract = "gseer.dataset-manifest/v1"
	RecordSchema    = "gseer.dataset/asset/v1"
)

// Commit is injected at build time via -ldflags "-X main.commit=...".
var Commit = "unknown"

// String renders the canonical version line.
func String() string {
	return Product + " " + Version + " (commit " + Commit +
		", record schema " + RecordSchema + ", pack contract " + DatasetContract +
		", " + runtime.GOOS + "/" + runtime.GOARCH + ")"
}
