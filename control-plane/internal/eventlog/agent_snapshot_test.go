package eventlog

import (
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"
)

// agentEntry is one entry as the Agent wrote it, in hex, from the fixture that
// the Agent's own test writes (see agent-api's write_snapshot_fixture).
type agentEntry struct {
	EventID       string `json:"event_id"`
	SubjectType   string `json:"subject_type"`
	SubjectID     string `json:"subject_id"`
	Sequence      uint64 `json:"sequence"`
	EventType     string `json:"event_type"`
	PrevEventHash string `json:"prev_event_hash"`
	Payload       string `json:"payload"`
	PayloadHash   string `json:"payload_hash"`
	ChainAnchor   *struct {
		LeaseID   uint64 `json:"lease_id"`
		BlockHash string `json:"block_hash"`
	} `json:"chain_anchor"`
	SignerPublicKey string `json:"signer_public_key"`
	Signature       string `json:"signature"`
}

func fixed32(t *testing.T, name, s string) [32]byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil || len(b) != 32 {
		t.Fatalf("%s: want 32 hex bytes, got %q", name, s)
	}
	var out [32]byte
	copy(out[:], b)
	return out
}

func mustHex(t *testing.T, name, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	return b
}

// TestTheAgentsOwnSnapshotPassesTheControlPlaneCheck reads the bytes the Agent
// signed (RUNNING, STOPPED, SNAPSHOT) and runs them through the same checks the
// Control Plane runs: the hash chain, each signature, and the snapshot's rules.
// The anchors in the fixture move between entries, as the finalized head does.
func TestTheAgentsOwnSnapshotPassesTheControlPlaneCheck(t *testing.T) {
	raw, err := os.ReadFile("testdata/agent_snapshot_chain.json")
	if err != nil {
		t.Fatalf("read fixture: %v", err)
	}
	var fixture []agentEntry
	if err := json.Unmarshal(raw, &fixture); err != nil {
		t.Fatalf("decode fixture: %v", err)
	}
	if len(fixture) != 3 || fixture[2].EventType != "SNAPSHOT" {
		t.Fatalf("fixture must be RUNNING, STOPPED and a SNAPSHOT; got %d entries", len(fixture))
	}
	entries := make([]Entry, 0, len(fixture))
	for _, a := range fixture {
		e := Entry{
			EventID:         fixed32(t, "event_id", a.EventID),
			SubjectType:     SubjectType(a.SubjectType),
			SubjectID:       mustHex(t, "subject_id", a.SubjectID),
			Sequence:        a.Sequence,
			PrevEventHash:   fixed32(t, "prev_event_hash", a.PrevEventHash),
			EventType:       a.EventType,
			Payload:         mustHex(t, "payload", a.Payload),
			PayloadHash:     fixed32(t, "payload_hash", a.PayloadHash),
			SignerPublicKey: fixed32(t, "signer_public_key", a.SignerPublicKey),
		}
		sig := mustHex(t, "signature", a.Signature)
		if len(sig) != 64 {
			t.Fatalf("signature: want 64 bytes")
		}
		copy(e.Signature[:], sig)
		if a.ChainAnchor != nil {
			e.ChainAnchor = &ChainAnchor{LeaseID: a.ChainAnchor.LeaseID, BlockHash: fixed32(t, "block_hash", a.ChainAnchor.BlockHash)}
		}
		entries = append(entries, e)
	}

	if err := VerifyChain(entries); err != nil {
		t.Fatalf("the Agent's chain must verify: %v", err)
	}
	if err := VerifyProviderSnapshots(entries); err != nil {
		t.Fatalf("the Agent's snapshot must pass the Control Plane's check: %v", err)
	}
	covered, snapshot := entries[1], entries[2]
	if *snapshot.ChainAnchor != *covered.ChainAnchor {
		t.Fatalf("the snapshot must carry the anchor of the entry it covers")
	}
	if entries[0].ChainAnchor.BlockHash == covered.ChainAnchor.BlockHash {
		t.Fatalf("the fixture's anchors must move between entries, or the reuse is not tested")
	}
}
