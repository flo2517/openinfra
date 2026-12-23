package gateway

import (
	"crypto/ed25519"
	"testing"
)

// The domain is 32 bytes with its NUL, as the Amendment states; a change is a new version.
func TestTheLeaseGetDomainIsThirtyTwoBytes(t *testing.T) {
	if len(LeaseGetDomain) != 32 {
		t.Fatalf("domain is %d bytes", len(LeaseGetDomain))
	}
}

func TestASignedReadVerifiesOnlyForItsOwnMailboxLeaseAndBlock(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	genesis := [32]byte{1}
	account := [32]byte{2}
	sig := SignLeaseGet(priv, genesis, "https://a.test", 7, account, 100)
	if !ed25519.Verify(pub, LeaseGetMessage(genesis, "https://a.test", 7, account, 100), sig) {
		t.Fatal("the signed read does not verify over its own message")
	}
	for name, msg := range map[string][]byte{
		"other mailbox": LeaseGetMessage(genesis, "https://b.test", 7, account, 100),
		"other lease":   LeaseGetMessage(genesis, "https://a.test", 8, account, 100),
		"other block":   LeaseGetMessage(genesis, "https://a.test", 7, account, 101),
		"other chain":   LeaseGetMessage([32]byte{9}, "https://a.test", 7, account, 100),
	} {
		if ed25519.Verify(pub, msg, sig) {
			t.Fatalf("the read verifies for %s", name)
		}
	}
}
