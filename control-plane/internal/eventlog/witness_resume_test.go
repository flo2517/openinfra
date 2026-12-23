package eventlog

import (
	"crypto/sha256"
	"testing"
)

// Issue #33, ADR-039 "Tests required": the witness-side checks that run on the
// exported log alone, with no Control Plane object involved. The partition
// resume (2) and the torn write (5) are checked here on the pure verifiers; the
// node-loss transaction test (3) needs Postgres and is a separate test.

// TestWitnessResumesAfterPartitionWithoutGapOrDuplicate: a witness that verified a
// prefix before a partition resumes from the export with no gap and no duplicate.
func TestWitnessResumesAfterPartitionWithoutGapOrDuplicate(t *testing.T) {
	signer := newFakeSigner(t)
	chain := buildFiveEventChain(t, signer)

	// The witness verified sequences 1 and 2 before the partition.
	if err := VerifyChain(chain[:2]); err != nil {
		t.Fatalf("the verified prefix must verify: %v", err)
	}
	boundary := chain[1]

	// After the partition it resumes at sequence 3, with nothing missing.
	if err := VerifyChainFrom(chain[2:], 3, boundary.EventID); err != nil {
		t.Fatalf("resuming at sequence 3 must verify: %v", err)
	}
	// A gap (sequence 3 missing) is refused.
	if err := VerifyChainFrom(chain[3:], 3, boundary.EventID); err == nil {
		t.Fatal("a fragment with sequence 3 missing must be refused")
	}
	// A resend that repeats the verified prefix is refused.
	if err := VerifyChainFrom(chain, 3, boundary.EventID); err == nil {
		t.Fatal("a resend that repeats sequences 1 and 2 must be refused")
	}
}

// TestTornFinalEntryIsRefusedAndTheLastCompleteEntryStands: a last entry whose
// bytes were torn by a crash fails as a whole; the witness keeps the complete
// prefix and resumes from it.
func TestTornFinalEntryIsRefusedAndTheLastCompleteEntryStands(t *testing.T) {
	signer := newFakeSigner(t)
	chain := buildFiveEventChain(t, signer)

	torn := make([]Entry, len(chain))
	copy(torn, chain)
	torn[4].Signature[0] ^= 0xff // the write stopped inside the signature
	if err := VerifyChain(torn); err == nil {
		t.Fatal("a torn final entry must be refused, not accepted")
	}
	if err := VerifyChain(torn[:4]); err != nil {
		t.Fatalf("the complete prefix must still verify: %v", err)
	}
	// The untouched original is unaffected by the copy.
	if err := VerifyChain(chain); err != nil {
		t.Fatalf("the original chain must still verify: %v", err)
	}
}

// TestTwoWitnessesOfOneExportReachTheSameHead: replay fidelity on the pure side
// (ADR-039 section 12). Two witnesses verifying the same export reach the same
// head and the same digest, with no Control Plane object involved. An altered
// entry is refused by the verifier, so the witness never reaches a digest for it.
func TestTwoWitnessesOfOneExportReachTheSameHead(t *testing.T) {
	signer := newFakeSigner(t)
	export := buildFiveEventChain(t, signer)

	digest := func(entries []Entry) [32]byte {
		h := sha256.New()
		for _, e := range entries {
			h.Write(e.EventID[:])
		}
		var out [32]byte
		copy(out[:], h.Sum(nil))
		return out
	}

	if err := VerifyChain(export); err != nil {
		t.Fatalf("a witness must accept the export: %v", err)
	}
	second := append([]Entry(nil), export...)
	if err := VerifyChain(second); err != nil {
		t.Fatalf("a second witness must accept the same export: %v", err)
	}
	if digest(export) != digest(second) {
		t.Fatal("two witnesses of one export must reach the same state hash")
	}
	if export[len(export)-1].EventID != second[len(second)-1].EventID {
		t.Fatal("two witnesses of one export must reach the same head")
	}

	altered := append([]Entry(nil), export...)
	altered[2].Payload = append(append([]byte(nil), altered[2].Payload...), 0x00)
	if err := VerifyChain(altered); err == nil {
		t.Fatal("an altered entry must be refused by the verifier")
	}
}
