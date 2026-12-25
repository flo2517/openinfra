package gateway

import (
	"context"
	"net/http"
	"testing"

	"github.com/openinfra/network/internal/compositesig"
	"github.com/openinfra/network/internal/ownname"
)

// declarationBy is declarationAt signed by another customer's key.
func (f *ownFixture) declarationBy(t *testing.T, priv *compositesig.PrivateKey, name string, lease, revision uint64, port uint16, salt byte) []byte {
	t.Helper()
	d := ownname.Declaration{
		FullName: name, Lease: lease, Port: port, Genesis: f.genesis,
		Key: priv.PublicKey(), Gateway: f.gateway, Revision: revision, Expiry: 5000,
	}
	for i := range d.Salt {
		d.Salt[i] = salt
	}
	msg, err := d.SignedBytes()
	if err != nil {
		t.Fatal(err)
	}
	d.Signature, err = priv.Sign(ownname.DeclarationContext, msg)
	if err != nil {
		t.Fatal(err)
	}
	sealed, err := d.Encode()
	if err != nil {
		t.Fatal(err)
	}
	return sealed
}

// Row 5 of suite 109, at the gateway: one customer holds a name, and another customer's declaration
// of the same name is refused while the first customer's record still agrees. Nothing changes: the
// name stays with the first customer, with its one record.
func TestASecondCustomerCannotTakeAHeldName(t *testing.T) {
	const name = "shop.example.com"
	f := newOwnFixture(t)
	f.leasePort = func(_ context.Context, lease uint64) (uint16, bool, error) {
		if lease == 8 {
			return 9443, true, nil
		}
		return 8443, true, nil
	}
	in := f.intake(t, true)
	if code := ownPost(t, in.Handler(), f.declarationAt(t, name, 7, 1, 8443, 0x9)); code != http.StatusNoContent {
		t.Fatalf("the first customer's declaration answered %d, want 204", code)
	}
	before := f.table.StateOf(name)
	if !before.Held || len(before.Decls) != 1 {
		t.Fatalf("the first customer does not hold the name: %+v", before)
	}

	other, err := compositesig.GenerateKey(compositesig.Composite65)
	if err != nil {
		t.Fatal(err)
	}
	in.cfg.RecordCheck = perHash(func([32]byte) ownname.Outcome { return ownname.AgreedPresent })
	code := ownPost(t, in.Handler(), f.declarationBy(t, other, name, 8, 1, 9443, 0x5))
	if code != http.StatusConflict {
		t.Fatalf("the second customer's declaration of the held name answered %d, want 409", code)
	}
	after := f.table.StateOf(name)
	if after.Tenant != before.Tenant || len(after.Decls) != 1 {
		t.Fatalf("the name moved or gained a record: before %+v, after %+v", before, after)
	}
}
