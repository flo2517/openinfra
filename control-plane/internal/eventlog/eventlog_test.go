package eventlog

import (
	"crypto/ed25519"
	"errors"
	"testing"
)

// fakeSigner is a minimal, in-memory Signer for tests -- exactly the
// shape blockchainbridge.Registrar's real Sign/PublicKey methods have,
// without needing a chain client to construct one.
type fakeSigner struct {
	public  ed25519.PublicKey
	private ed25519.PrivateKey
}

func newFakeSigner(t *testing.T) fakeSigner {
	t.Helper()
	public, private, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	return fakeSigner{public: public, private: private}
}

func (f fakeSigner) PublicKey() [32]byte {
	var key [32]byte
	copy(key[:], f.public)
	return key
}

func (f fakeSigner) Sign(payload []byte) [64]byte {
	var signature [64]byte
	copy(signature[:], ed25519.Sign(f.private, payload))
	return signature
}

// TestEventIDIsDeterministic pins ADR-039 §1's core claim: two
// independently-constructed replicas that receive the same event content
// compute the same event_id without coordinating -- i.e. EventID is a
// pure function of its documented inputs, nothing else.
func TestEventIDIsDeterministic(t *testing.T) {
	payloadHash := [32]byte{1, 2, 3}
	prev := [32]byte{4, 5, 6}
	a := EventID(SubjectWorkloadLifecycle, []byte("workload-1"), 3, prev, "RUNNING", payloadHash)
	b := EventID(SubjectWorkloadLifecycle, []byte("workload-1"), 3, prev, "RUNNING", payloadHash)
	if a != b {
		t.Fatalf("expected identical event_id for identical inputs, got %x vs %x", a, b)
	}
	c := EventID(SubjectWorkloadLifecycle, []byte("workload-1"), 4, prev, "RUNNING", payloadHash)
	if a == c {
		t.Fatalf("expected a different sequence to change event_id")
	}
}

// TestSignAndVerifyEntryRoundTrips exercises Sign/VerifyEntry together:
// a freshly signed Entry (with and without a chain anchor) must verify.
func TestSignAndVerifyEntryRoundTrips(t *testing.T) {
	signer := newFakeSigner(t)
	entry := Sign(signer, SubjectWorkloadLifecycle, []byte("workload-1"), 1, ZeroHash, "SCHEDULING", nil, nil)
	if err := VerifyEntry(entry); err != nil {
		t.Fatalf("expected a freshly signed entry to verify, got %v", err)
	}

	anchored := Sign(signer, SubjectWorkloadLifecycle, []byte("workload-1"), 2, entry.EventID, "LEASED", []byte("payload"), &ChainAnchor{LeaseID: 42, BlockHash: [32]byte{9, 9, 9}})
	if err := VerifyEntry(anchored); err != nil {
		t.Fatalf("expected an anchored, signed entry to verify, got %v", err)
	}
}

// TestSignatureCoversChainAnchor is the regression test for the judgment
// call SignedBytes' doc comment names explicitly: swapping a validly
// signed event's chain_anchor to a different (but well-formed) anchor
// must invalidate the signature, not silently succeed. If this test
// fails, ADR-039 §5's "anchored to finalized chain facts" guarantee is
// not actually enforced by the signature.
func TestSignatureCoversChainAnchor(t *testing.T) {
	signer := newFakeSigner(t)
	entry := Sign(signer, SubjectWorkloadLifecycle, []byte("workload-1"), 1, ZeroHash, "LEASED", []byte("payload"), &ChainAnchor{LeaseID: 1, BlockHash: [32]byte{1}})
	tampered := entry
	tampered.ChainAnchor = &ChainAnchor{LeaseID: 999, BlockHash: [32]byte{2}}
	if err := VerifyEntry(tampered); err == nil {
		t.Fatal("expected swapping the chain_anchor to invalidate the signature")
	}
}

// TestSignatureCoversSigner is the identical regression test for
// signer_public_key: a party cannot take a validly signed event and
// relabel it as signed by a different key.
func TestSignatureCoversSigner(t *testing.T) {
	signerA := newFakeSigner(t)
	signerB := newFakeSigner(t)
	entry := Sign(signerA, SubjectWorkloadLifecycle, []byte("workload-1"), 1, ZeroHash, "SCHEDULING", nil, nil)
	tampered := entry
	tampered.SignerPublicKey = signerB.PublicKey()
	if err := VerifyEntry(tampered); err == nil {
		t.Fatal("expected relabeling signer_public_key to invalidate the signature")
	}
}

// TestVerifyEntryRejectsPayloadTamper: changing Payload without
// re-signing must be detected, since payload_hash (covered by both
// event_id and the signature) would no longer match.
func TestVerifyEntryRejectsPayloadTamper(t *testing.T) {
	signer := newFakeSigner(t)
	entry := Sign(signer, SubjectWorkloadLifecycle, []byte("workload-1"), 1, ZeroHash, "RUNNING", []byte("container-abc"), nil)
	entry.Payload = []byte("container-evil")
	if err := VerifyEntry(entry); err == nil {
		t.Fatal("expected a tampered payload (stale payload_hash) to fail verification")
	}
}

// TestVerifyChainAcceptsAValidRun builds a 3-event, single-subject chain
// exactly the way workloadapi.PostgresRepository's dual-write would
// (SCHEDULING -> LEASE_PENDING -> LEASED, the last carrying a chain
// anchor) and confirms a witness's VerifyChain accepts it whole.
func TestVerifyChainAcceptsAValidRun(t *testing.T) {
	signer := newFakeSigner(t)
	e1 := Sign(signer, SubjectWorkloadLifecycle, []byte("workload-1"), 1, ZeroHash, "SCHEDULING", nil, nil)
	e2 := Sign(signer, SubjectWorkloadLifecycle, []byte("workload-1"), 2, e1.EventID, "LEASE_PENDING", []byte("provider-1"), nil)
	e3 := Sign(signer, SubjectWorkloadLifecycle, []byte("workload-1"), 3, e2.EventID, "LEASED", nil, &ChainAnchor{LeaseID: 7, BlockHash: [32]byte{7, 7, 7}})
	if err := VerifyChain([]Entry{e1, e2, e3}); err != nil {
		t.Fatalf("expected a well-formed chain to verify, got %v", err)
	}
}

// TestVerifyChainDetectsHashChainBreak: a subject's history that skips or
// substitutes an event (its own prev_event_hash chain broken) must be
// rejected, not silently accepted as "close enough".
func TestVerifyChainDetectsHashChainBreak(t *testing.T) {
	signer := newFakeSigner(t)
	e1 := Sign(signer, SubjectWorkloadLifecycle, []byte("workload-1"), 1, ZeroHash, "SCHEDULING", nil, nil)
	// e2 claims to follow e1 but its prev_event_hash points at the wrong
	// value (as if an event were dropped/reordered).
	e2 := Sign(signer, SubjectWorkloadLifecycle, []byte("workload-1"), 2, [32]byte{1, 1, 1}, "LEASE_PENDING", nil, nil)
	err := VerifyChain([]Entry{e1, e2})
	if err == nil {
		t.Fatal("expected a hash-chain break to be detected")
	}
}

// buildFiveEventChain is the shared fixture for the pruning tests: a
// well-formed 5-event subject chain (sequences 1..5, each following the
// previous one's EventID).
func buildFiveEventChain(t *testing.T, signer fakeSigner) []Entry {
	t.Helper()
	e1 := Sign(signer, SubjectWorkloadLifecycle, []byte("workload-1"), 1, ZeroHash, "SCHEDULING", nil, nil)
	e2 := Sign(signer, SubjectWorkloadLifecycle, []byte("workload-1"), 2, e1.EventID, "LEASE_PENDING", []byte("provider-1"), nil)
	e3 := Sign(signer, SubjectWorkloadLifecycle, []byte("workload-1"), 3, e2.EventID, "LEASED", nil, &ChainAnchor{LeaseID: 7, BlockHash: [32]byte{7, 7, 7}})
	e4 := Sign(signer, SubjectWorkloadLifecycle, []byte("workload-1"), 4, e3.EventID, "RUNNING", []byte("container-abc"), &ChainAnchor{LeaseID: 7, BlockHash: [32]byte{7, 7, 7}})
	e5 := Sign(signer, SubjectWorkloadLifecycle, []byte("workload-1"), 5, e4.EventID, "SNAPSHOT", nil, &ChainAnchor{LeaseID: 7, BlockHash: [32]byte{7, 7, 7}})
	return []Entry{e1, e2, e3, e4, e5}
}

// TestVerifyChainFromAcceptsAPrunedLogResumingAtASnapshot is B3's core
// regression (ADR-039 §8): after Prune deletes sequences < snapshot, a
// witness catching up receives the SNAPSHOT first and VerifyChain's
// genesis-from-1 assumption would reject the legitimately pruned history.
// The snapshot is verified on its own (VerifyEntry), then everything
// after it with the snapshot as the chain's starting boundary.
func TestVerifyChainFromAcceptsAPrunedLogResumingAtASnapshot(t *testing.T) {
	signer := newFakeSigner(t)
	chain := buildFiveEventChain(t, signer)

	// Prune at the sequence-5 SNAPSHOT keeps only the snapshot itself.
	// A witness that had already verified sequences 1..4 elsewhere
	// receives from the snapshot onward.
	snapshot := chain[4]
	if err := VerifyEntry(snapshot); err != nil {
		t.Fatalf("the snapshot boundary entry must verify on its own: %v", err)
	}
	// The post-snapshot fragment is empty here; the meaningful case is
	// events appended after the snapshot:
	afterSnapshot := Sign(signer, SubjectWorkloadLifecycle, []byte("workload-1"), 6, snapshot.EventID, "STOPPED", nil, &ChainAnchor{LeaseID: 7, BlockHash: [32]byte{7, 7, 7}})
	if err := VerifyChainFrom([]Entry{afterSnapshot}, snapshot.Sequence+1, snapshot.EventID); err != nil {
		t.Fatalf("a pruned log resumed at its snapshot boundary must verify: %v", err)
	}

	// And the old genesis-assuming verifier indeed rejects the same
	// fragment -- the exact incompatibility B3 names.
	if err := VerifyChain([]Entry{afterSnapshot}); err == nil {
		t.Fatal("VerifyChain must reject a post-prune fragment (it no longer starts at sequence 1)")
	}
}

// TestVerifyChainFromRejectsWrongStartSequence: a fragment whose first
// entry's sequence does not match the declared start must be rejected,
// not silently renumbered.
func TestVerifyChainFromRejectsWrongStartSequence(t *testing.T) {
	signer := newFakeSigner(t)
	chain := buildFiveEventChain(t, signer)
	// Claim the fragment starts at 3 but hand it entries 2..5.
	err := VerifyChainFrom(chain[1:], 3, chain[0].EventID)
	if err == nil {
		t.Fatal("expected a start-sequence mismatch to be rejected")
	}
}

// TestVerifyChainFromRejectsWrongStartPrevHash: the first entry's
// prev_event_hash must equal the declared boundary hash -- a fragment
// spliced onto the wrong snapshot (or a tampered boundary) must fail as
// a chain break.
func TestVerifyChainFromRejectsWrongStartPrevHash(t *testing.T) {
	signer := newFakeSigner(t)
	chain := buildFiveEventChain(t, signer)
	// Sequence matches (4 == 4) so the sequence check passes; the
	// declared boundary hash does not match the fragment's first entry's
	// actual prev_event_hash.
	err := VerifyChainFrom(chain[3:], 4, [32]byte{9, 9, 9})
	if err == nil {
		t.Fatal("expected a start-prev-hash mismatch to be rejected as a chain break")
	}
	if !errors.Is(err, ErrHashChainBreak) {
		t.Fatalf("expected ErrHashChainBreak, got %v", err)
	}
}

// TestVerifyChainFromDetectsTamperAfterTheBoundary: the boundary only
// vouches for the chain up to the snapshot; a tampered entry after it
// must still be caught.
func TestVerifyChainFromDetectsTamperAfterBoundary(t *testing.T) {
	signer := newFakeSigner(t)
	chain := buildFiveEventChain(t, signer)
	snapshot := chain[4]
	e6 := Sign(signer, SubjectWorkloadLifecycle, []byte("workload-1"), 6, snapshot.EventID, "STOPPED", nil, &ChainAnchor{LeaseID: 7, BlockHash: [32]byte{7, 7, 7}})
	tampered := e6
	tampered.Payload = []byte("evil") // payload_hash now stale: VerifyEntry must catch it
	err := VerifyChainFrom([]Entry{tampered}, snapshot.Sequence+1, snapshot.EventID)
	if err == nil {
		t.Fatal("expected tampering after the boundary to be detected")
	}
}

// TestVerifyChainAnchorsRejectsUnfinalizedAnchor: an event claiming a
// chain_anchor that the chain does not actually confirm must be rejected
// by a witness checking against real chain state (ADR-039 §5).
func TestVerifyChainAnchorsRejectsUnfinalizedAnchor(t *testing.T) {
	signer := newFakeSigner(t)
	entry := Sign(signer, SubjectWorkloadLifecycle, []byte("workload-1"), 1, ZeroHash, "LEASED", nil, &ChainAnchor{LeaseID: 5, BlockHash: [32]byte{5}})
	checker := fakeChainAnchorChecker{found: false}
	if err := VerifyChainAnchors([]Entry{entry}, checker); err == nil {
		t.Fatal("expected an anchor the chain does not confirm to be rejected")
	}
	checker.found = true
	if err := VerifyChainAnchors([]Entry{entry}, checker); err != nil {
		t.Fatalf("expected a confirmed anchor to verify, got %v", err)
	}
}

type fakeChainAnchorChecker struct{ found bool }

func (f fakeChainAnchorChecker) LeaseExistsAtBlock(uint64, [32]byte) (bool, error) {
	return f.found, nil
}
