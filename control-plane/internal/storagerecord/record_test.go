package storagerecord

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"os"
	"strings"
	"testing"
)

const now = 1_800_000_000

var genesis = [32]byte(bytes.Repeat([]byte{0x47}, 32))

func sample() (Record, ed25519.PrivateKey) {
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{7}, 32))
	return Record{
		ChainGenesis: genesis,
		Account:      [32]byte(bytes.Repeat([]byte{0xac}, 32)),
		PublicKey:    [32]byte(key.Public().(ed25519.PublicKey)),
		SignedAt:     now - 10,
		Address:      "203.0.113.7:50060",
	}, key
}

// The Rust side checks the same file (agent-core/src/storage_record.rs).
func TestTheCommittedVectorIsWhatIsSignedHere(t *testing.T) {
	record, key := sample()
	wire, err := record.Sign(key)
	if err != nil {
		t.Fatal(err)
	}
	committed, err := os.ReadFile("testdata/record-v1.hex")
	if err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(string(committed)) != hex.EncodeToString(wire) {
		t.Fatalf("got %x", wire)
	}
	if got, err := Verify(wire, genesis, now); err != nil || got != record {
		t.Fatalf("got %+v, %v", got, err)
	}
}

func TestVerifyRefuses(t *testing.T) {
	record, key := sample()
	wire, err := record.Sign(key)
	if err != nil {
		t.Fatal(err)
	}
	changed := func(at int) []byte {
		out := bytes.Clone(wire)
		out[at] ^= 1
		return out
	}
	for name, c := range map[string]struct {
		wire []byte
		now  uint64
		want error
	}{
		"too large":       {make([]byte, MaxRecordBytes+1), now, ErrTooLarge},
		"truncated":       {wire[:len(wire)-1], now, ErrMalformed},
		"trailing byte":   {append(bytes.Clone(wire), 0), now, ErrMalformed},
		"short":           {wire[:80], now, ErrMalformed},
		"version":         {changed(3), now, ErrUnsupportedVersion},
		"chain":           {changed(4), now, ErrWrongChain},
		"another account": {changed(36), now, ErrBadSignature},
		"another address": {changed(headerBytes), now, ErrBadSignature},
		"signature":       {changed(len(wire) - 1), now, ErrBadSignature},
		"future":          {wire, now - 10 - MaxFutureSkewSecs - 1, ErrFromTheFuture},
		"expired":         {wire, now - 10 + MaxLifetimeSecs + 1, ErrExpired},
	} {
		if _, err := Verify(c.wire, genesis, c.now); !errors.Is(err, c.want) {
			t.Errorf("%s: got %v, want %v", name, err, c.want)
		}
	}
	for _, at := range []uint64{now - 10 - MaxFutureSkewSecs, now - 10 + MaxLifetimeSecs} {
		if _, err := Verify(wire, genesis, at); err != nil {
			t.Errorf("at %d: %v", at, err)
		}
	}
}

func TestSignRefusesAnotherKeyAndABadAddress(t *testing.T) {
	record, key := sample()
	other := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{8}, 32))
	if _, err := record.Sign(other); !errors.Is(err, ErrBadSignature) {
		t.Errorf("another key: %v", err)
	}
	for _, address := range []string{"", "a b:1", "é:1", strings.Repeat("a", MaxAddressBytes+1)} {
		record.Address = address
		if _, err := record.Sign(key); !errors.Is(err, ErrBadAddress) {
			t.Errorf("%q: %v", address, err)
		}
	}
}
