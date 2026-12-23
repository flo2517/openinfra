package observationbatch

import (
	"bytes"
	"errors"
	"testing"
)

func TestSealedBatchRoundTripsAndOpensAsBefore(t *testing.T) {
	v, sk, genesis, signer := loadVector(t)
	original := sealedOf(t, v.Batches[0])
	b, err := MarshalSealed(original)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	got, err := UnmarshalSealed(b)
	if err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if got.Header != original.Header || got.Digest != original.Digest ||
		!bytes.Equal(got.Envelope, original.Envelope) || !bytes.Equal(got.Signature, original.Signature) {
		t.Fatal("round trip changed the sealed batch")
	}
	if _, err := Open(sk, genesis, signer, got); err != nil {
		t.Fatalf("the round-tripped batch no longer opens: %v", err)
	}
}

func TestUnmarshalSealedRefusesMalformedInput(t *testing.T) {
	v, _, _, _ := loadVector(t)
	good, err := MarshalSealed(sealedOf(t, v.Batches[0]))
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	cases := map[string][]byte{
		"empty":        {},
		"bad magic":    append([]byte("NOPE"), good[4:]...),
		"bad version":  append(append([]byte("OISB"), 9), good[5:]...),
		"truncated":    good[:len(good)-1],
		"trailing":     append(append([]byte(nil), good...), 0),
		"oversize env": oversizeEnvelope(good),
	}
	for name, input := range cases {
		if _, err := UnmarshalSealed(input); !errors.Is(err, ErrMalformed) {
			t.Errorf("%s: err = %v, want ErrMalformed", name, err)
		}
	}
}

// oversizeEnvelope rewrites the envelope length to one beyond the limit.
func oversizeEnvelope(good []byte) []byte {
	out := append([]byte(nil), good...)
	const lenOffset = 4 + 1 + 8 + 1 + 8 + 8 + 16 + 1 + 16 + 32
	n := uint32(MaxEnvelopeBytes + 1)
	out[lenOffset] = byte(n)
	out[lenOffset+1] = byte(n >> 8)
	out[lenOffset+2] = byte(n >> 16)
	out[lenOffset+3] = byte(n >> 24)
	return out
}
