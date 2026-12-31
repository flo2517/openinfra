package main

import (
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/openinfra/network/internal/eventlog"
	sharedv1 "github.com/openinfra/network/protocol/generated/go/shared/v1"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/types/known/timestamppb"
)

type testSigner struct{ private ed25519.PrivateKey }

func newTestSigner(seedByte byte) testSigner {
	seed := make([]byte, ed25519.SeedSize)
	for i := range seed {
		seed[i] = seedByte
	}
	return testSigner{private: ed25519.NewKeyFromSeed(seed)}
}

func (s testSigner) PublicKey() [32]byte {
	var key [32]byte
	copy(key[:], s.private.Public().(ed25519.PublicKey))
	return key
}

func (s testSigner) Sign(payload []byte) [64]byte {
	var sig [64]byte
	copy(sig[:], ed25519.Sign(s.private, payload))
	return sig
}

const testProvider = "provider-a"

// chain builds a valid attestation chain for one workload, signed by signer.
func chain(t *testing.T, signer testSigner, workload string, events ...string) []eventlog.Entry {
	t.Helper()
	subject := []byte(testProvider + ":" + workload)
	var out []eventlog.Entry
	prev := [32]byte{}
	for i, event := range events {
		anchor := &eventlog.ChainAnchor{LeaseID: 9, BlockHash: [32]byte{7}}
		entry := eventlog.Sign(signer, eventlog.SubjectProviderAttested, subject, uint64(i+1), prev, event, []byte(`{"state":"`+event+`"}`), anchor)
		out = append(out, entry)
		prev = entry.EventID
	}
	return out
}

// toEnvelopes converts entries to the wire shape a provider would export.
func toEnvelopes(entries []eventlog.Entry) []*sharedv1.EventEnvelope {
	out := make([]*sharedv1.EventEnvelope, 0, len(entries))
	for _, e := range entries {
		envelope := &sharedv1.EventEnvelope{
			EventId:         hex.EncodeToString(e.EventID[:]),
			EventType:       e.EventType,
			Timestamp:       timestamppb.New(time.Unix(1, 0)),
			Payload:         e.Payload,
			SubjectType:     string(e.SubjectType),
			SubjectId:       e.SubjectID,
			Sequence:        e.Sequence,
			PrevEventHash:   e.PrevEventHash[:],
			PayloadHash:     e.PayloadHash[:],
			SignerPublicKey: e.SignerPublicKey[:],
			SignatureBytes:  e.Signature[:],
		}
		if e.ChainAnchor != nil {
			envelope.ChainAnchor = &sharedv1.ChainAnchor{LeaseId: e.ChainAnchor.LeaseID, BlockHash: e.ChainAnchor.BlockHash[:]}
		}
		out = append(out, envelope)
	}
	return out
}

func pinned(s testSigner) [32]byte { return s.PublicKey() }

func TestAValidExportVerifies(t *testing.T) {
	signer := newTestSigner(1)
	entries := append(chain(t, signer, "w1", "RUNNING", "STOPPED"), chain(t, signer, "w2", "RUNNING")...)
	report, err := verifyExport(toEnvelopes(entries), testProvider, pinned(signer))
	if err != nil {
		t.Fatalf("valid export refused: %v", err)
	}
	if len(report.Subjects) != 2 {
		t.Fatalf("want 2 workload chains, got %d", len(report.Subjects))
	}
	if report.Subjects[0].Entries != 2 {
		t.Fatalf("w1 should have 2 entries, got %d", report.Subjects[0].Entries)
	}
}

func TestATamperedPayloadIsRefused(t *testing.T) {
	signer := newTestSigner(1)
	envelopes := toEnvelopes(chain(t, signer, "w1", "RUNNING", "STOPPED"))
	envelopes[1].Payload = []byte(`{"state":"RUNNING"}`)
	if _, err := verifyExport(envelopes, testProvider, pinned(signer)); err == nil {
		t.Fatal("tampered payload accepted")
	}
}

func TestAWrongLinkIsRefused(t *testing.T) {
	signer := newTestSigner(1)
	envelopes := toEnvelopes(chain(t, signer, "w1", "RUNNING", "STOPPED"))
	envelopes[1].PrevEventHash = make([]byte, 32)
	if _, err := verifyExport(envelopes, testProvider, pinned(signer)); err == nil {
		t.Fatal("broken link accepted")
	}
}

func TestAnotherKeyIsRefused(t *testing.T) {
	signer := newTestSigner(1)
	other := newTestSigner(2)
	envelopes := toEnvelopes(chain(t, other, "w1", "RUNNING"))
	_, err := verifyExport(envelopes, testProvider, pinned(signer))
	if err == nil || !strings.Contains(err.Error(), "pinned key") {
		t.Fatalf("entry from another key not refused by name: %v", err)
	}
}

func TestAnotherProvidersSubjectIsRefused(t *testing.T) {
	signer := newTestSigner(1)
	envelopes := toEnvelopes(chain(t, signer, "w1", "RUNNING"))
	if _, err := verifyExport(envelopes, "provider-b", pinned(signer)); err == nil {
		t.Fatal("subject of another provider accepted")
	}
}

func TestAMissingAnchorIsRefused(t *testing.T) {
	signer := newTestSigner(1)
	envelopes := toEnvelopes(chain(t, signer, "w1", "RUNNING"))
	envelopes[0].ChainAnchor = nil
	_, err := verifyExport(envelopes, testProvider, pinned(signer))
	if err == nil || !strings.Contains(err.Error(), "no chain anchor") {
		t.Fatalf("missing anchor not refused by name: %v", err)
	}
}

func TestTheExportParsesFromProtojson(t *testing.T) {
	signer := newTestSigner(1)
	envelopes := toEnvelopes(chain(t, signer, "w1", "RUNNING"))
	var items []json.RawMessage
	for _, envelope := range envelopes {
		raw, err := protojson.Marshal(envelope)
		if err != nil {
			t.Fatal(err)
		}
		items = append(items, raw)
	}
	raw, err := json.Marshal(items)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := parseExport(raw)
	if err != nil {
		t.Fatalf("export refused: %v", err)
	}
	if _, err := verifyExport(parsed, testProvider, pinned(signer)); err != nil {
		t.Fatalf("round-tripped export refused: %v", err)
	}
}

func TestAnEmptyExportVerifiesNothing(t *testing.T) {
	if _, err := verifyExport(nil, testProvider, pinned(newTestSigner(1))); err == nil {
		t.Fatal("an export with no event was reported as verified")
	}
}
