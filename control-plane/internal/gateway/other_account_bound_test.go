package gateway

import (
	"encoding/hex"
	"net/http"
	"testing"
)

// The per-name bound counts the declaring account's own entries only. Another
// account's closed or pending entries for the same name must not block a move.
func TestOtherAccountsEntriesDoNotBlockAName(t *testing.T) {
	f := newOwnFixture(t)
	in := f.intake(t, true)
	other := hex.EncodeToString(make([]byte, 32)) // a seller's account, not the fixture's tenant
	in.mu.Lock()
	for lease := uint64(1); lease <= maxOwnDeclsPerName; lease++ {
		in.decls[dkey("shop.example.com", lease)] = ownDecl{Name: "shop.example.com", Lease: lease, Account: other}
	}
	in.mu.Unlock()
	if code := ownPost(t, in.Handler(), f.declaration(t, "shop.example.com", 7, 1)); code != http.StatusNoContent {
		t.Fatalf("a name held by four entries of another account answered %d for the tenant, want 204", code)
	}
}
