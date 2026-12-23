package tenantobjects

import (
	"bytes"
	"crypto/ed25519"
	"google.golang.org/grpc/codes"
	"strings"
	"testing"

	"github.com/openinfra/network/internal/compositesig"
)

// A fixed test key: the composite seed (Ed25519 half and ML-DSA seed) from fixed bytes.
func writeTestKey(t *testing.T) *GrantKey {
	t.Helper()
	storage := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x31}, ed25519.SeedSize))
	mldsaSeed := bytes.Repeat([]byte{0x32}, 32)
	key, err := NewGrantKey(storage, mldsaSeed)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func writeTerms() WriteTerms {
	return WriteTerms{
		Genesis:       [32]byte{0xaa},
		Lease:         42,
		Agent:         [32]byte{0xbb},
		Streams:       WriteStreamStdout | WriteStreamMetrics,
		MaxDayBytes:   64 * 1024,
		MaxTotalBytes: 1 << 20,
		ExpiryHeight:  ExpiryForLeaseEnd(5_000),
		Nodes:         [][32]byte{{0x01}, {0x02}},
	}
}

func TestWriteGrantRoundTripsAndVerifies(t *testing.T) {
	key := writeTestKey(t)
	grant, err := SignWriteGrant(key, writeTerms())
	if err != nil {
		t.Fatal(err)
	}
	got, err := OpenWriteGrant(grant, key.PublicKey())
	if err != nil {
		t.Fatalf("a signed grant does not open: %v", err)
	}
	if got.Lease != 42 || got.ExpiryHeight != 5_000+WriteGrantExpiryBlocks || len(got.Nodes) != 2 {
		t.Fatalf("terms: %+v", got)
	}
}

func TestWriteGrantRefusesAChangedBodyOrAnotherKey(t *testing.T) {
	key := writeTestKey(t)
	grant, err := SignWriteGrant(key, writeTerms())
	if err != nil {
		t.Fatal(err)
	}
	tampered := grant
	tampered.Body = append([]byte(nil), grant.Body...)
	tampered.Body[len(writeBodyMagic)+1+32+8+32+1+8] ^= 1 // a byte of the max total bytes
	if _, err := OpenWriteGrant(tampered, key.PublicKey()); err == nil {
		t.Fatal("a changed body verified")
	}
	if _, err := OpenWriteGrant(grant, bytes.Repeat([]byte{9}, len(key.PublicKey()))); err == nil {
		t.Fatal("a grant opened under another storage key")
	}
}

func TestWriteGrantIsNotAReadGrant(t *testing.T) {
	key := writeTestKey(t)
	grant, err := SignWriteGrant(key, writeTerms())
	if err != nil {
		t.Fatal(err)
	}
	// A write grant is signed under its own context, so the read context does not verify it.
	if err := compositesig.Verify(grant.PublicKey, GrantContext, grant.Body, grant.Signature); err == nil {
		t.Fatal("a write grant verified under the read grant context")
	}
}

func TestWriteNodesWG1(t *testing.T) {
	terms := writeTerms()
	provider := [32]byte{0x01}
	if err := CheckWriteNodes(terms, provider); err != nil {
		t.Fatalf("one provider node is allowed: %v", err)
	}
	terms.Nodes = [][32]byte{{0x01}, {0x01}}
	if err := CheckWriteNodes(terms, provider); err == nil {
		t.Fatal("a node named twice passed")
	}
	terms.Nodes = [][32]byte{{0x01}, {0x02}, {0x03}}
	if err := CheckWriteNodes(terms, [32]byte{0x01}); err != nil {
		t.Fatalf("three distinct nodes with one provider node: %v", err)
	}
	if err := CheckWriteNodes(WriteTerms{Nodes: [][32]byte{{0x01}, {0x09}}}, [32]byte{0x01}); err != nil {
		t.Fatalf("one provider node is allowed: %v", err)
	}
	// Two of the lease's own provider's nodes: refused (WG1).
	if err := CheckWriteNodes(WriteTerms{Nodes: [][32]byte{{0x01}, {0x01}}}, [32]byte{0x01}); err == nil {
		t.Fatal("two provider nodes passed")
	}
}

func TestCheckWritePutScopeQuotaAndExpiry(t *testing.T) {
	terms := writeTerms()
	ok := "observation/42/stdout/" + strings.Repeat("0", 32) + "/00000000000000000000.sealed"
	if err := CheckWritePut(terms, ok, 100, 4_000, 0, 0); err != nil {
		t.Fatalf("an in-grant put was refused: %v", err)
	}
	cases := map[string]func() error{
		"another lease": func() error {
			return CheckWritePut(terms, "observation/43/stdout/x/y.sealed", 1, 4_000, 0, 0)
		},
		"stderr not in the grant": func() error {
			return CheckWritePut(terms, "observation/42/stderr/x/y.sealed", 1, 4_000, 0, 0)
		},
		"a name outside observation": func() error {
			return CheckWritePut(terms, "tenant/42/x.sealed", 1, 4_000, 0, 0)
		},
		"over the day limit": func() error {
			return CheckWritePut(terms, ok, 100, 4_000, terms.MaxDayBytes-WriteMinObjectBytes+1, 0)
		},
		"over the total limit": func() error {
			return CheckWritePut(terms, ok, 100, 4_000, 0, terms.MaxTotalBytes-WriteMinObjectBytes+1)
		},
		"after expiry": func() error {
			return CheckWritePut(terms, ok, 1, terms.ExpiryHeight, 0, 0)
		},
	}
	for name, run := range cases {
		if err := run(); err == nil {
			t.Fatalf("%s was accepted", name)
		}
	}
}

func TestPutDecisionIsIdempotentAndRefusesDifferentBytes(t *testing.T) {
	write, err := PutDecision(false, nil, []byte("a"))
	if err != nil || !write {
		t.Fatalf("a new name is written: %v %v", write, err)
	}
	write, err = PutDecision(true, []byte("a"), []byte("a"))
	if err != nil || write {
		t.Fatalf("the same bytes succeed without a write: %v %v", write, err)
	}
	if _, err := PutDecision(true, []byte("a"), []byte("b")); err == nil {
		t.Fatal("different bytes under a name were accepted")
	}
}

// Limits count disk: a tiny object still costs WriteMinObjectBytes.
func TestCheckWritePutCountsAtLeastAnObjectOfDisk(t *testing.T) {
	terms := writeTerms()
	terms.MaxDayBytes = WriteMinObjectBytes * 2
	ok := "observation/42/stdout/" + strings.Repeat("0", 32) + "/00000000000000000000.sealed"
	if err := CheckWritePut(terms, ok, 1, 4_000, 0, 0); err != nil {
		t.Fatalf("one small object fits: %v", err)
	}
	if err := CheckWritePut(terms, ok, 1, 4_000, WriteMinObjectBytes+1, 0); err == nil {
		t.Fatal("a small object past the day limit in disk was accepted")
	}
}

// Disk is counted in whole 4 KiB blocks: 9,000 bytes cost three blocks.
func TestCheckWritePutRoundsDiskUpToBlocks(t *testing.T) {
	terms := writeTerms()
	terms.MaxDayBytes = 3 * WriteDiskBlock
	ok := "observation/42/stdout/" + strings.Repeat("0", 32) + "/00000000000000000000.sealed"
	if err := CheckWritePut(terms, ok, 9_000, 4_000, 0, 0); err != nil {
		t.Fatalf("9,000 bytes fit in three blocks: %v", err)
	}
	if err := CheckWritePut(terms, ok, 9_000, 4_000, 1, 0); err == nil {
		t.Fatal("9,000 bytes plus one byte of day use passed a three-block limit")
	}
}

func TestPutAfterRefusalSeparatesBusyLimitsAndFinal(t *testing.T) {
	cases := []struct {
		code  codes.Code
		again bool
		want  PutAction
	}{
		{codes.Unavailable, false, PutRetrySoon},
		{codes.ResourceExhausted, false, PutHoldUntilNextWindow},
		{codes.ResourceExhausted, true, PutFinal},
		{codes.AlreadyExists, false, PutFinal},
		{codes.PermissionDenied, false, PutFinal},
	}
	for _, c := range cases {
		if got := PutAfterRefusal(c.code, c.again); got != c.want {
			t.Fatalf("%v (again %v): got %v, want %v", c.code, c.again, got, c.want)
		}
	}
	if ListAfterRefusal(codes.ResourceExhausted) != PutRetrySoon {
		t.Fatal("a listing refused for rate must wait, not stop")
	}
}
