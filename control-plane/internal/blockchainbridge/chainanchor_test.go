package blockchainbridge

import (
	"context"
	"encoding/hex"
	"errors"
	"strings"
	"testing"

	"github.com/openinfra/network/internal/tenantcall"
)

// fakeAnchorChain is an in-memory node with one finalized chain. Blocks are
// keyed by height, and leases are keyed by block hash.
type fakeAnchorChain struct {
	finalizedHash  string
	headers        map[string]Header
	canonicalByNum map[uint64]string
	leasesAtBlock  map[string]map[string]bool
	headerErr      error
	storageErr     error
}

func (f *fakeAnchorChain) FinalizedHead(context.Context) (string, error) {
	return f.finalizedHash, nil
}

func (f *fakeAnchorChain) HeaderAt(_ context.Context, hash string) (Header, error) {
	if f.headerErr != nil {
		return Header{}, f.headerErr
	}
	header, ok := f.headers[strings.ToLower(hash)]
	if !ok {
		return Header{}, errors.New("unknown block")
	}
	return header, nil
}

func (f *fakeAnchorChain) BlockHashAt(_ context.Context, number uint64) (string, bool, error) {
	hash, ok := f.canonicalByNum[number]
	return hash, ok, nil
}

func (f *fakeAnchorChain) Storage(_ context.Context, key, blockHash string) ([]byte, bool, error) {
	if f.storageErr != nil {
		return nil, false, f.storageErr
	}
	if f.leasesAtBlock[strings.ToLower(blockHash)][key] {
		return []byte{1}, true, nil
	}
	return nil, false, nil
}

func anchorHash(b byte) [32]byte {
	var h [32]byte
	for i := range h {
		h[i] = b
	}
	return h
}

func hashHex(h [32]byte) string { return "0x" + hex.EncodeToString(h[:]) }

// newAnchorFixture builds a chain whose finalized head is at height 10. Block
// 5 is canonical and holds lease 7. Block 12 is above the finalized head, so
// it is not final yet. Block 3 is a stale fork at height 3, so the canonical
// block at height 3 is a different hash.
func newAnchorFixture() (*fakeAnchorChain, [32]byte, [32]byte, [32]byte, [32]byte) {
	canonical5 := anchorHash(0x05)
	forkAt3 := anchorHash(0xf3)
	canonical3 := anchorHash(0x03)
	above := anchorHash(0x12)
	finalized10 := anchorHash(0x10)
	chain := &fakeAnchorChain{
		finalizedHash: hashHex(finalized10),
		headers: map[string]Header{
			hashHex(canonical5):  {Number: "0x5"},
			hashHex(forkAt3):     {Number: "0x3"},
			hashHex(canonical3):  {Number: "0x3"},
			hashHex(above):       {Number: "0xc"},
			hashHex(finalized10): {Number: "0xa"},
		},
		canonicalByNum: map[uint64]string{5: hashHex(canonical5), 3: hashHex(canonical3), 10: hashHex(finalized10)},
		leasesAtBlock: map[string]map[string]bool{
			hashHex(canonical5): {LeaseStorageKey(7): true},
			hashHex(above):      {LeaseStorageKey(7): true},
			hashHex(forkAt3):    {LeaseStorageKey(7): true},
		},
	}
	return chain, canonical5, above, forkAt3, canonical3
}

func TestChainAnchorAcceptsFinalizedCanonicalLease(t *testing.T) {
	chain, canonical5, _, _, _ := newAnchorFixture()
	ok, err := NewChainAnchorVerifier(chain).LeaseExistsAtBlock(7, canonical5)
	if err != nil || !ok {
		t.Fatalf("LeaseExistsAtBlock = %v, %v; want true, nil", ok, err)
	}
}

func TestChainAnchorRejectsBlockAboveFinalizedHead(t *testing.T) {
	chain, _, above, _, _ := newAnchorFixture()
	ok, err := NewChainAnchorVerifier(chain).LeaseExistsAtBlock(7, above)
	if err != nil || ok {
		t.Fatalf("unfinalized block = %v, %v; want false, nil", ok, err)
	}
}

func TestChainAnchorRejectsNonCanonicalForkBlock(t *testing.T) {
	chain, _, _, forkAt3, _ := newAnchorFixture()
	ok, err := NewChainAnchorVerifier(chain).LeaseExistsAtBlock(7, forkAt3)
	if err != nil || ok {
		t.Fatalf("fork block = %v, %v; want false, nil", ok, err)
	}
}

func TestChainAnchorRejectsMissingLease(t *testing.T) {
	chain, canonical5, _, _, _ := newAnchorFixture()
	ok, err := NewChainAnchorVerifier(chain).LeaseExistsAtBlock(99, canonical5)
	if err != nil || ok {
		t.Fatalf("missing lease = %v, %v; want false, nil", ok, err)
	}
}

func TestChainAnchorFailsClosedOnRPCError(t *testing.T) {
	chain, canonical5, _, _, _ := newAnchorFixture()
	chain.storageErr = errors.New("connection reset")
	ok, err := NewChainAnchorVerifier(chain).LeaseExistsAtBlock(7, canonical5)
	if err == nil || ok {
		t.Fatalf("RPC failure = %v, %v; want false and an error", ok, err)
	}
}

// recordChain serves one real lease record for every known lease key.
type recordChain struct {
	*fakeAnchorChain
	record []byte
}

func (c recordChain) Storage(ctx context.Context, key, blockHash string) ([]byte, bool, error) {
	_, found, err := c.fakeAnchorChain.Storage(ctx, key, blockHash)
	if err != nil || !found {
		return nil, false, err
	}
	return c.record, true, nil
}

func TestLeaseProviderAtBlock(t *testing.T) {
	chain, canonical5, above, forkAt3, _ := newAnchorFixture()
	provider := anchorHash(0xaa)
	record := make([]byte, tenantcall.LeaseRecordLen)
	copy(record, provider[:])
	verifier := NewChainAnchorVerifier(recordChain{chain, record})

	got, found, err := verifier.LeaseProviderAtBlock(7, canonical5)
	if err != nil || !found || got != provider {
		t.Fatalf("LeaseProviderAtBlock = %x, %v, %v; want the record's provider", got, found, err)
	}
	for name, hash := range map[string][32]byte{"above the finalized head": above, "on a fork": forkAt3} {
		if _, found, err := verifier.LeaseProviderAtBlock(7, hash); err != nil || found {
			t.Fatalf("%s: found=%v err=%v, want not found", name, found, err)
		}
	}
	if _, found, err := verifier.LeaseProviderAtBlock(99, canonical5); err != nil || found {
		t.Fatalf("absent lease: found=%v err=%v, want not found", found, err)
	}
	if _, found, err := NewChainAnchorVerifier(recordChain{chain, record[:40]}).LeaseProviderAtBlock(7, canonical5); err == nil || found {
		t.Fatalf("short record: found=%v err=%v, want an error", found, err)
	}
}

// prunedChain has only the finalized head's state left.
type prunedChain struct {
	*fakeAnchorChain
	record []byte
}

func (c prunedChain) Storage(_ context.Context, key, blockHash string) ([]byte, bool, error) {
	if blockHash != c.finalizedHash {
		return nil, false, &RPCError{Code: 4003, Message: "State already discarded"}
	}
	return c.record, key == LeaseStorageKey(7), nil
}

// An anchor older than the states a node keeps is still checked, from the lease's own start.
func TestChainAnchorOlderThanTheKeptStates(t *testing.T) {
	provider := anchorHash(0xaa)
	for name, c := range map[string]struct {
		start byte
		lease uint64
		want  bool
	}{
		"created before the anchor": {start: 4, lease: 7, want: true},
		"created at the anchor":     {start: 5, lease: 7, want: true},
		"created after the anchor":  {start: 6, lease: 7},
		"another lease":             {start: 4, lease: 99},
	} {
		chain, canonical5, _, forkAt3, _ := newAnchorFixture()
		record := make([]byte, tenantcall.LeaseRecordLen)
		copy(record, provider[:])
		record[96] = c.start
		verifier := NewChainAnchorVerifier(prunedChain{chain, record})
		got, found, err := verifier.LeaseProviderAtBlock(c.lease, canonical5)
		if err != nil || found != c.want || (found && got != provider) {
			t.Errorf("%s: LeaseProviderAtBlock = %x, %v, %v; want found=%v", name, got, found, err, c.want)
		}
		if _, found, err := verifier.LeaseProviderAtBlock(c.lease, forkAt3); err != nil || found {
			t.Errorf("%s: a fork's block: found=%v err=%v, want not found", name, found, err)
		}
	}
}
