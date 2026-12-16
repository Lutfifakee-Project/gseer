package updater

import "github.com/Lutfifakee-Project/gseer/internal/store"

// storeDB aliases the store type so the updater can open staging databases
// without exposing internals.
type storeDB = store.DB

// openStoreDB opens (creating if needed) a database file with migrations.
func openStoreDB(path string) (*storeDB, error) {
	return store.Open(path)
}
