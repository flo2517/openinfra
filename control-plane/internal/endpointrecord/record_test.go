package endpointrecord

import (
	"crypto/ed25519"
	"encoding/hex"
	"os"
	"strings"
	"testing"
)

var testGenesis = [32]byte{0x47, 0x47, 0x47, 0x47, 0x47, 0x47, 0x47, 0x47, 0x47, 0x47, 0x47, 0x47, 0x47, 0x47, 0x47, 0x47, 0x47, 0x47, 0x47, 0x47, 0x47, 0x47, 0x47, 0x47, 0x47, 0x47, 0x47, 0x47, 0x47, 0x47, 0x47, 0x47}

const testNow uint64 = 1_800_000_000

// The committed vector from the Rust side: key seed 7, the fixed fields of
// the Rust tests. Verifying it here pins the two layouts to each other.
func TestTheCommittedRustVectorVerifies(t *testing.T) {
	raw, err := os.ReadFile("testdata/endpoint_record_v1.hex")
	if err != nil {
		t.Fatal(err)
	}
	wire, err := hex.DecodeString(strings.TrimSpace(string(raw)))
	if err != nil {
		t.Fatal(err)
	}
	r, err := Verify(wire, testGenesis, testNow)
	if err != nil {
		t.Fatalf("the Rust vector must verify: %v", err)
	}
	if r.Endpoint != "203.0.113.7:7443" || r.IngressKbps != 1_000_000 || r.EgressKbps != 500_000 {
		t.Fatalf("fields differ from the Rust fixture: %+v", r)
	}
	if r.KeyPin != [32]byte{0x9c, 0x9c, 0x9c, 0x9c, 0x9c, 0x9c, 0x9c, 0x9c, 0x9c, 0x9c, 0x9c, 0x9c, 0x9c, 0x9c, 0x9c, 0x9c, 0x9c, 0x9c, 0x9c, 0x9c, 0x9c, 0x9c, 0x9c, 0x9c, 0x9c, 0x9c, 0x9c, 0x9c, 0x9c, 0x9c, 0x9c, 0x9c} {
		t.Fatal("key pin differs from the Rust fixture")
	}
}

func build(t *testing.T, seed byte, signedAt uint64, endpoint string) []byte {
	t.Helper()
	key := ed25519.NewKeyFromSeed(append([]byte{seed}, make([]byte, 31)...))
	pub := key.Public().(ed25519.PublicKey)
	body := []byte{0, 0, 0, 1}
	body = append(body, testGenesis[:]...)
	body = append(body, pub...)
	var s [8]byte
	putU64(s[:], signedAt)
	body = append(body, s[:]...)
	body = append(body, byte(0), byte(0), byte(0), byte(len(endpoint)))
	body = append(body, endpoint...)
	var k [8]byte
	putU64(k[:], 1_000_000)
	body = append(body, k[:]...)
	putU64(k[:], 500_000)
	body = append(body, k[:]...)
	body = append(body, make([]byte, 32)...)
	msg := append([]byte(RecordDomain), body...)
	return append(body, ed25519.Sign(key, msg)...)
}

func putU64(b []byte, v uint64) {
	for i := 7; i >= 0; i-- {
		b[i] = byte(v)
		v >>= 8
	}
}

func TestAChangedEndpointFailsTheSignature(t *testing.T) {
	wire := build(t, 1, testNow-10, "203.0.113.7:7443")
	wire[4+32+32+8+4] ^= 0x01
	if _, err := Verify(wire, testGenesis, testNow); err != ErrBadSignature {
		t.Fatalf("want ErrBadSignature, got %v", err)
	}
}

func TestAnotherChainIsRefused(t *testing.T) {
	wire := build(t, 1, testNow-10, "203.0.113.7:7443")
	if _, err := Verify(wire, [32]byte{1}, testNow); err != ErrWrongChain {
		t.Fatalf("want ErrWrongChain, got %v", err)
	}
}

func TestTheSkewAndLifetimeBounds(t *testing.T) {
	if _, err := Verify(build(t, 1, testNow+MaxFutureSkewSecs+1, "a:1"), testGenesis, testNow); err != ErrFromTheFuture {
		t.Fatalf("future: want ErrFromTheFuture, got %v", err)
	}
	if _, err := Verify(build(t, 1, testNow+MaxFutureSkewSecs, "a:1"), testGenesis, testNow); err != nil {
		t.Fatalf("at the skew bound: %v", err)
	}
	if _, err := Verify(build(t, 1, testNow-MaxLifetimeSecs-1, "a:1"), testGenesis, testNow); err != ErrExpired {
		t.Fatalf("expired: want ErrExpired, got %v", err)
	}
}

func TestTruncatedAndOversizeAndBadEndpoint(t *testing.T) {
	wire := build(t, 1, testNow-10, "a:1")
	if _, err := Verify(wire[:len(wire)-1], testGenesis, testNow); err == nil {
		t.Fatal("a truncated record must be refused")
	}
	if _, err := Verify(make([]byte, MaxRecordBytes+1), testGenesis, testNow); err != ErrTooLarge {
		t.Fatalf("want ErrTooLarge, got %v", err)
	}
	bad := build(t, 1, testNow-10, "has space:1")
	if _, err := Verify(bad, testGenesis, testNow); err != ErrBadEndpoint {
		t.Fatalf("want ErrBadEndpoint, got %v", err)
	}
}
