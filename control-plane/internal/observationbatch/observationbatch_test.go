package observationbatch

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"testing"

	"github.com/openinfra/network/internal/hybridkem"
)

// vector mirrors testdata/observation_batch_v1.json, written by the Rust test
// write_go_vector in provider-agent/crates/agent-chain/src/observation_seal.rs.
type vector struct {
	Format             string        `json:"format"`
	GenesisHex         string        `json:"genesis_hex"`
	RecipientSeedHex   string        `json:"recipient_seed_hex"`
	SignerPublicKeyHex string        `json:"signer_public_key_hex"`
	Batches            []vectorBatch `json:"batches"`
}

type vectorBatch struct {
	LeaseID       uint64 `json:"lease_id"`
	Stream        string `json:"stream"`
	FirstSequence uint64 `json:"first_sequence"`
	LastSequence  uint64 `json:"last_sequence"`
	EnvelopeHex   string `json:"envelope_hex"`
	DigestHex     string `json:"digest_hex"`
	SignatureHex  string `json:"signature_hex"`
	Records       []struct {
		Sequence     uint64 `json:"sequence"`
		ReceivedAtMs uint64 `json:"received_at_ms"`
		PayloadHex   string `json:"payload_hex"`
	} `json:"records"`
	Gaps []struct {
		FirstSequence  uint64 `json:"first_sequence"`
		LastSequence   uint64 `json:"last_sequence"`
		DroppedRecords uint64 `json:"dropped_records"`
		DroppedBytes   uint64 `json:"dropped_bytes"`
	} `json:"gaps"`
}

const vectorPath = "testdata/observation_batch_v1.json"

func loadVector(t *testing.T) (vector, *hybridkem.PrivateKey, [32]byte, []byte) {
	t.Helper()
	raw, err := os.ReadFile(vectorPath)
	if err != nil {
		t.Fatalf("read vector: %v", err)
	}
	var v vector
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatalf("parse vector: %v", err)
	}
	if v.Format != "openinfra-observation-go-vector-v1" {
		t.Fatalf("unexpected vector format %q", v.Format)
	}
	seed := mustHex(t, v.RecipientSeedHex)
	sk, err := hybridkem.NewPrivateKey(seed)
	if err != nil {
		t.Fatalf("recipient key: %v", err)
	}
	var genesis [32]byte
	copy(genesis[:], mustHex(t, v.GenesisHex))
	return v, sk, genesis, mustHex(t, v.SignerPublicKeyHex)
}

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatalf("hex: %v", err)
	}
	return b
}

func streamOf(t *testing.T, name string) Stream {
	t.Helper()
	switch name {
	case "stdout":
		return StreamStdout
	case "stderr":
		return StreamStderr
	case "metrics":
		return StreamMetrics
	}
	t.Fatalf("unknown stream %q", name)
	return 0
}

func sealedOf(t *testing.T, b vectorBatch) Sealed {
	t.Helper()
	var digest [32]byte
	copy(digest[:], mustHex(t, b.DigestHex))
	return Sealed{
		Header: Header{
			LeaseID:       b.LeaseID,
			Stream:        streamOf(t, b.Stream),
			FirstSequence: b.FirstSequence,
			LastSequence:  b.LastSequence,
		},
		Envelope:  mustHex(t, b.EnvelopeHex),
		Digest:    digest,
		Signature: mustHex(t, b.SignatureHex),
	}
}

// Every batch in the Rust-generated vector opens, verifies and decodes to the
// records and gaps Rust wrote.
func TestOpensTheRustVector(t *testing.T) {
	v, sk, genesis, signer := loadVector(t)
	for i, b := range v.Batches {
		opened, err := Open(sk, genesis, signer, sealedOf(t, b))
		if err != nil {
			t.Fatalf("batch %d: open: %v", i, err)
		}
		if len(opened.Records) != len(b.Records) {
			t.Fatalf("batch %d: %d records, want %d", i, len(opened.Records), len(b.Records))
		}
		for j, want := range b.Records {
			got := opened.Records[j]
			if got.Sequence != want.Sequence || got.ReceivedAtMs != want.ReceivedAtMs {
				t.Errorf("batch %d record %d: header fields differ", i, j)
			}
			if !bytes.Equal(got.Payload, mustHex(t, want.PayloadHex)) {
				t.Errorf("batch %d record %d: payload differs", i, j)
			}
		}
		if len(opened.Gaps) != len(b.Gaps) {
			t.Fatalf("batch %d: %d gaps, want %d", i, len(opened.Gaps), len(b.Gaps))
		}
		for j, want := range b.Gaps {
			got := opened.Gaps[j]
			if got.FirstSequence != want.FirstSequence || got.LastSequence != want.LastSequence ||
				got.DroppedRecords != want.DroppedRecords || got.DroppedBytes != want.DroppedBytes {
				t.Errorf("batch %d gap %d: fields differ", i, j)
			}
		}
	}
}

func TestMetricsStreamIsPreserved(t *testing.T) {
	v, sk, genesis, signer := loadVector(t)
	var metrics vectorBatch
	for _, b := range v.Batches {
		if b.Stream == "metrics" {
			metrics = b
		}
	}
	opened, err := Open(sk, genesis, signer, sealedOf(t, metrics))
	if err != nil {
		t.Fatalf("open metrics batch: %v", err)
	}
	if opened.Header.Stream != StreamMetrics {
		t.Fatalf("stream = %d, want metrics", opened.Header.Stream)
	}
}

// A tampered envelope is caught by the digest before the HPKE open.
func TestTamperedEnvelopeIsRefusedByDigest(t *testing.T) {
	v, sk, genesis, signer := loadVector(t)
	sealed := sealedOf(t, v.Batches[0])
	sealed.Envelope[len(sealed.Envelope)-1] ^= 1
	_, err := Open(sk, genesis, signer, sealed)
	if !errors.Is(err, ErrDigestMismatch) {
		t.Fatalf("err = %v, want ErrDigestMismatch", err)
	}
}

// A tampered digest is caught by the signature check, which runs first.
func TestTamperedDigestFailsTheSignature(t *testing.T) {
	v, sk, genesis, signer := loadVector(t)
	sealed := sealedOf(t, v.Batches[0])
	sealed.Digest[0] ^= 1
	_, err := Open(sk, genesis, signer, sealed)
	if !errors.Is(err, ErrSignature) {
		t.Fatalf("err = %v, want ErrSignature", err)
	}
}

// A header moved to another lease fails the signature, so it cannot be replayed.
func TestMovedHeaderFailsTheSignature(t *testing.T) {
	v, sk, genesis, signer := loadVector(t)
	sealed := sealedOf(t, v.Batches[0])
	sealed.Header.LeaseID++
	_, err := Open(sk, genesis, signer, sealed)
	if !errors.Is(err, ErrSignature) {
		t.Fatalf("err = %v, want ErrSignature", err)
	}
}

// A batch from another chain (different genesis) does not open.
func TestWrongGenesisFailsTheOpen(t *testing.T) {
	v, sk, _, signer := loadVector(t)
	var other [32]byte
	other[0] = 0xff
	_, err := Open(sk, other, signer, sealedOf(t, v.Batches[0]))
	if err == nil {
		t.Fatal("open succeeded under the wrong genesis")
	}
}

// A signature from another identity is refused.
func TestWrongSignerIsRefused(t *testing.T) {
	v, sk, genesis, _ := loadVector(t)
	other := mustHex(t, v.SignerPublicKeyHex)
	other[len(other)-1] ^= 1 // keep the length, change the key
	_, err := Open(sk, genesis, other, sealedOf(t, v.Batches[0]))
	if !errors.Is(err, ErrSignature) {
		t.Fatalf("err = %v, want ErrSignature", err)
	}
}

// Truncated and trailing-byte plaintext is refused as malformed, never panics.
func TestDecodeRefusesTruncatedAndTrailingInput(t *testing.T) {
	valid := minimalPlaintext()
	if _, err := decode(valid); err != nil {
		t.Fatalf("valid plaintext refused: %v", err)
	}
	for cut := 0; cut < len(valid); cut++ {
		if _, err := decode(valid[:cut]); err == nil {
			t.Fatalf("cut at %d decoded", cut)
		}
	}
	trailing := append(append([]byte(nil), valid...), 0)
	if _, err := decode(trailing); !errors.Is(err, ErrMalformed) {
		t.Fatalf("trailing: err = %v, want ErrMalformed", err)
	}
}

// minimalPlaintext encodes one stdout record with no gaps, in the v1 layout.
func minimalPlaintext() []byte {
	h := Header{LeaseID: 7, Stream: StreamStdout, FirstSequence: 0, LastSequence: 0}
	out := []byte{formatVersion}
	out = append(out, headerTail(h)...)
	out = append(out, 1, 0, 0, 0) // one record
	out = append(out, 0, 0, 0, 0, 0, 0, 0, 0)
	out = append(out, 5, 0, 0, 0, 0, 0, 0, 0)
	out = append(out, 2, 0, 0, 0)
	out = append(out, 'h', 'i')
	out = append(out, 0, 0, 0, 0) // no gaps
	return out
}
