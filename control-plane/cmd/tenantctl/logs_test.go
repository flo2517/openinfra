package main

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/openinfra/network/internal/hybridkem"
	"github.com/openinfra/network/internal/observationbatch"
)

type logsVector struct {
	GenesisHex       string `json:"genesis_hex"`
	RecipientSeedHex string `json:"recipient_seed_hex"`
	SignerPublicHex  string `json:"signer_public_key_hex"`
	Batches          []struct {
		LeaseID       uint64 `json:"lease_id"`
		Stream        string `json:"stream"`
		FirstSequence uint64 `json:"first_sequence"`
		LastSequence  uint64 `json:"last_sequence"`
		EnvelopeHex   string `json:"envelope_hex"`
		DigestHex     string `json:"digest_hex"`
		SignatureHex  string `json:"signature_hex"`
	} `json:"batches"`
}

const logsVectorPath = "../../internal/observationbatch/testdata/observation_batch_proto_v1.json"

func loadLogsVector(t *testing.T) (logsVector, *hybridkem.PrivateKey, [32]byte, []byte) {
	t.Helper()
	blob, err := os.ReadFile(logsVectorPath)
	if err != nil {
		t.Fatalf("read vector: %v", err)
	}
	var v logsVector
	if err := json.Unmarshal(blob, &v); err != nil {
		t.Fatalf("parse vector: %v", err)
	}
	seed, _ := hex.DecodeString(v.RecipientSeedHex)
	sk, err := hybridkem.NewPrivateKey(seed)
	if err != nil {
		t.Fatalf("recipient key: %v", err)
	}
	var genesis [32]byte
	gb, _ := hex.DecodeString(v.GenesisHex)
	copy(genesis[:], gb)
	signer, _ := hex.DecodeString(v.SignerPublicHex)
	return v, sk, genesis, signer
}

func (v logsVector) sealed(t *testing.T, i int) observationbatch.Sealed {
	t.Helper()
	b := v.Batches[i]
	stream := observationbatch.StreamStdout
	if b.Stream == "metrics" {
		stream = observationbatch.StreamMetrics
	}
	var s observationbatch.Sealed
	s.Header = observationbatch.Header{LeaseID: b.LeaseID, Stream: stream, FirstSequence: b.FirstSequence, LastSequence: b.LastSequence}
	s.Envelope, _ = hex.DecodeString(b.EnvelopeHex)
	d, _ := hex.DecodeString(b.DigestHex)
	copy(s.Digest[:], d)
	s.Signature, _ = hex.DecodeString(b.SignatureHex)
	return s
}

// The stdout chain of the committed vector: the first batch, then the continuation.
func TestLogsReportsFullCoverageFromTheStart(t *testing.T) {
	v, sk, genesis, signer := loadLogsVector(t)
	var out bytes.Buffer
	batches := []observationbatch.Sealed{v.sealed(t, 0), v.sealed(t, 2)}
	if err := printVerifiedLogs(&out, sk, genesis, signer, batches, time.Now()); err != nil {
		t.Fatalf("print: %v", err)
	}
	text := out.String()
	if !strings.Contains(text, "verified from sequence 0 through 3") {
		t.Fatalf("coverage not reported from the start:\n%s", text)
	}
	if !strings.Contains(text, "not claimed to be complete") {
		t.Fatalf("log completeness must not be claimed:\n%s", text)
	}
}

// Joining mid-stream, with the first batch removed: the reader says what it knows
// and that nothing before is known.
func TestLogsReportsAMidStreamStartingPoint(t *testing.T) {
	v, sk, genesis, signer := loadLogsVector(t)
	var out bytes.Buffer
	if err := printVerifiedLogs(&out, sk, genesis, signer, []observationbatch.Sealed{v.sealed(t, 2)}, time.Now()); err != nil {
		t.Fatalf("print: %v", err)
	}
	if !strings.Contains(out.String(), "verified from sequence 3, nothing known before it") {
		t.Fatalf("mid-stream coverage not reported:\n%s", out.String())
	}
}

// A batch that fails the chain stops the read and is returned as an error.
func TestLogsStopsAtABrokenLink(t *testing.T) {
	v, sk, genesis, signer := loadLogsVector(t)
	var out bytes.Buffer
	// The continuation first, then the first batch: the second is out of order.
	err := printVerifiedLogs(&out, sk, genesis, signer, []observationbatch.Sealed{v.sealed(t, 0), v.sealed(t, 0)}, time.Now())
	if err == nil {
		t.Fatal("a replayed batch must stop the read with an error")
	}
}

func TestReadSealedBatchesFiltersByLeaseAndStream(t *testing.T) {
	v, _, _, _ := loadLogsVector(t)
	dir := t.TempDir()
	for i := range v.Batches {
		blob, err := observationbatch.MarshalSealed(v.sealed(t, i))
		if err != nil {
			t.Fatalf("marshal %d: %v", i, err)
		}
		name := filepath.Join(dir, "batch-"+string(rune('a'+i))+".sealed")
		if err := os.WriteFile(name, blob, 0o600); err != nil {
			t.Fatalf("write: %v", err)
		}
	}
	if err := os.WriteFile(filepath.Join(dir, "notes.txt"), []byte("ignored"), 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}
	stdout, err := readSealedBatches(dir, 42, observationbatch.StreamStdout)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	if len(stdout) != 2 || stdout[0].Header.FirstSequence != 0 || stdout[1].Header.FirstSequence != 3 {
		t.Fatalf("stdout batches = %d, want the two stdout batches in sequence order", len(stdout))
	}
	other, err := readSealedBatches(dir, 7, observationbatch.StreamStdout)
	if err != nil || len(other) != 0 {
		t.Fatalf("another lease returned %d batches, err %v", len(other), err)
	}
}

// The object name prefix is what the sink's layout promises: lease, then stream.
func TestObservationObjectPrefix(t *testing.T) {
	if got := observationObjectPrefix(42, "stdout"); got != "observation/42/stdout/" {
		t.Fatalf("prefix = %q", got)
	}
}
