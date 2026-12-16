package updater

import "github.com/Lutfifakee-Project/gseer/internal/packloader"

// openPackForTest opens a verified pack for staging simulation.
func openPackForTest(path string) (*packloader.Pack, error) {
	return packloader.Open(path)
}
