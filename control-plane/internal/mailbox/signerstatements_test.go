package mailbox

import (
	"errors"
	"testing"
	"time"

	"github.com/openinfra/network/internal/compositesig"
	"github.com/openinfra/network/internal/signerstatement"
)

// signerFixture returns a composite key whose Ed25519 half is the provider's registered key, a store that has
// read a list where that key is Active, and a statement encoder for it.
func signerFixture(t *testing.T, now func() uint64) (*compositesig.PrivateKey, [32]byte, *SignerStatementStore) {
	t.Helper()
	k, err := compositesig.GenerateKey(compositesig.Composite65)
	if err != nil {
		t.Fatal(err)
	}
	var ed [32]byte
	copy(ed[:], k.PublicKey()[:32])
	endpoints := storeAt(listOf(ed))
	endpoints.now = now
	endpoints.clock = func() time.Time { return time.Unix(int64(now()), 0) }
	return k, ed, NewSignerStatementStore(epGenesis, endpoints, now)
}

func enc(t *testing.T, k *compositesig.PrivateKey, ed [32]byte, issued, expires uint64) []byte {
	t.Helper()
	wire, err := signerstatement.Encode(k, signerstatement.Statement{
		Genesis: epGenesis, Account: ed, PolicyVersion: signerstatement.PolicyVersion,
		Issued: issued, Expires: expires, Enforces: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	return wire
}

func TestAStoredStatementIsServedUntilItExpires(t *testing.T) {
	now := uint64(1000)
	k, ed, s := signerFixture(t, func() uint64 { return now })
	wire := enc(t, k, ed, 900, 1500)
	if err := s.Put(wire, ed); err != nil {
		t.Fatalf("put: %v", err)
	}
	got, err := s.Get(ed)
	if err != nil || string(got) != string(wire) {
		t.Fatalf("get: %v", err)
	}
	now = 1500
	if _, err := s.Get(ed); !errors.Is(err, ErrSignerNotServed) {
		t.Fatalf("an expired statement must not be served: %v", err)
	}
}

func TestAnOlderOrRepeatedStatementIsStaleOrIdentical(t *testing.T) {
	now := uint64(1000)
	k, ed, s := signerFixture(t, func() uint64 { return now })
	newer := enc(t, k, ed, 950, 1500)
	older := enc(t, k, ed, 900, 1500)
	if err := s.Put(newer, ed); err != nil {
		t.Fatal(err)
	}
	if err := s.Put(older, ed); !errors.Is(err, ErrSignerStale) {
		t.Fatalf("an older statement is stale: %v", err)
	}
	if err := s.Put(newer, ed); err != nil {
		t.Fatalf("the identical statement again is accepted: %v", err)
	}
}

func TestAnUnregisteredKeyAndAnotherChainAreRefused(t *testing.T) {
	now := uint64(1000)
	k, ed, s := signerFixture(t, func() uint64 { return now })
	var other [32]byte
	other[0] = 1
	if err := s.Put(enc(t, k, ed, 900, 1500), other); err == nil {
		t.Fatal("a key that is not registered is refused")
	}
	wrongChain, err := signerstatement.Encode(k, signerstatement.Statement{
		Genesis: [32]byte{1}, Account: ed, PolicyVersion: signerstatement.PolicyVersion,
		Issued: 900, Expires: 1500, Enforces: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Put(wrongChain, ed); !errors.Is(err, signerstatement.ErrBinding) {
		t.Fatalf("another chain is refused: %v", err)
	}
}

func TestAnUnusableListServesNothing(t *testing.T) {
	now := uint64(1000)
	k, ed, s := signerFixture(t, func() uint64 { return now })
	if err := s.Put(enc(t, k, ed, 900, 1500), ed); err != nil {
		t.Fatal(err)
	}
	s.endpoints.mu.Lock()
	s.endpoints.providersAt = time.Unix(int64(now)-3600, 0)
	s.endpoints.mu.Unlock()
	if _, err := s.Get(ed); !errors.Is(err, ErrRegistryDown) {
		t.Fatalf("a stale list must not serve a statement: %v", err)
	}
}
