package tenantsnapshot

import "testing"

// The adapter's real behaviour needs running nodes: that is the E2E suite. Here
// the test pins the shape the snapshot code relies on.
func TestStoreAdapterHasTheSignaturesTheSnapshotCodeTakes(t *testing.T) {
	put, get := StoreAdapter(nil, nil, t.TempDir())
	if put == nil || get == nil {
		t.Fatal("the adapter must return both functions")
	}
}
