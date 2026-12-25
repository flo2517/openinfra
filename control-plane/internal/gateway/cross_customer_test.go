package gateway

import (
	"context"
	"encoding/hex"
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

// leaseByNumber gives each lease its own facts, so two customers hold two leases.
type leaseByNumber map[uint64]LeaseFacts

func (m leaseByNumber) LeaseFacts(_ context.Context, lease uint64) (LeaseFacts, bool, error) {
	facts, ok := m[lease]
	return facts, ok, nil
}

// Row 5 of suite 109, at the gateway: the first customer holds a name on its lease, and the second
// customer declares the same name on a lease of its own. While the first customer's record still
// agrees the answer is 409; once that record is gone it is 204, and the name moves to the second
// customer. Both customers' leases are their own, so the refusal is the name's, not the lease's.
func TestASecondCustomerGetsTheNameOnlyOnceTheFirstRecordIsGone(t *testing.T) {
	const name = "shop.example.com"
	f := newOwnFixture(t)
	f.leasePort = func(_ context.Context, lease uint64) (uint16, bool, error) {
		if lease == 8 {
			return 9443, true, nil
		}
		return 8443, true, nil
	}
	other, err := compositesig.GenerateKey(compositesig.Composite65)
	if err != nil {
		t.Fatal(err)
	}
	consumerA := f.leases.facts.Consumer
	var consumerB [32]byte
	copy(consumerB[:], other.PublicKey()[:32])
	in := f.intake(t, true)
	in.cfg.Leases = leaseByNumber{
		7: {Active: true, Consumer: consumerA},
		8: {Active: true, Consumer: consumerB},
	}
	in.cfg.PresentKey = func(_ context.Context, consumer [32]byte) ([32]byte, error) {
		if consumer == consumerB {
			return consumerB, nil
		}
		return consumerA, nil
	}

	if code := ownPost(t, in.Handler(), f.declarationAt(t, name, 7, 1, 8443, 0x9)); code != http.StatusNoContent {
		t.Fatalf("the first customer's declaration answered %d, want 204", code)
	}
	before := f.table.StateOf(name)
	if !before.Held || before.Tenant != hex.EncodeToString(consumerA[:]) {
		t.Fatalf("the first customer does not hold the name: %+v", before)
	}
	in.mu.Lock()
	holderRecord := in.decls[dkey(name, 7)].H
	in.mu.Unlock()

	// While the first customer's record still agrees, the second customer is refused.
	in.cfg.RecordCheck = perHash(func([32]byte) ownname.Outcome { return ownname.AgreedPresent })
	if code := ownPost(t, in.Handler(), f.declarationBy(t, other, name, 8, 1, 9443, 0x5)); code != http.StatusConflict {
		t.Fatalf("the second customer while the first holds the name answered %d, want 409", code)
	}
	if st := f.table.StateOf(name); st.Tenant != before.Tenant || len(st.Decls) != 1 {
		t.Fatalf("the name moved while the first customer's record agrees: %+v", st)
	}

	// Once the first customer's record is gone, the same declaration is accepted.
	in.cfg.RecordCheck = perHash(func(h [32]byte) ownname.Outcome {
		if hex.EncodeToString(h[:]) == holderRecord {
			return ownname.AgreedAbsent
		}
		return ownname.AgreedPresent
	})
	if code := ownPost(t, in.Handler(), f.declarationBy(t, other, name, 8, 2, 9443, 0x5)); code != http.StatusNoContent {
		t.Fatalf("the second customer once the first record is gone answered %d, want 204", code)
	}
	if st := f.table.StateOf(name); st.Tenant != hex.EncodeToString(consumerB[:]) {
		t.Fatalf("the name did not move to the second customer: %+v", st)
	}
}
