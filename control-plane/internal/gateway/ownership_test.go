package gateway

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"net"
	"testing"
	"time"

	"github.com/openinfra/network/internal/compositesig"
)

func testKey(t *testing.T) *compositesig.PrivateKey {
	t.Helper()
	seed := bytes.Repeat([]byte{7}, compositesig.SeedSize)
	k, err := compositesig.NewPrivateKey(compositesig.Composite65, seed)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func testChallenge(t *testing.T, address string, lease uint64) Challenge {
	t.Helper()
	var genesis, account, bh [32]byte
	genesis[0], account[0], bh[0] = 1, 2, 3
	c, err := NewChallenge(genesis, account, lease, 500, bh, address)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestMessageGoldenVector(t *testing.T) {
	c := Challenge{Lease: 1, FinalizedBlock: 2, Address: "8.8.8.8:443"}
	// nonce 32 zeros, genesis 32 zeros, account 32 zeros, lease BE, block BE,
	// block hash 32 zeros, address length BE, address.
	want := make([]byte, 0, 32*3+8+8+32+2+13)
	want = append(want, make([]byte, 96)...)
	var u [8]byte
	binary.BigEndian.PutUint64(u[:], 1)
	want = append(want, u[:]...)
	binary.BigEndian.PutUint64(u[:], 2)
	want = append(want, u[:]...)
	want = append(want, make([]byte, 32)...)
	want = append(want, 0x00, 0x0b)
	want = append(want, []byte("8.8.8.8:443")...)
	if !bytes.Equal(c.Message(), want) {
		t.Fatalf("message encoding drifted:\n got %s\nwant %s", hex.EncodeToString(c.Message()), hex.EncodeToString(want))
	}
}

func TestHonestAnswerProvesTheEndpoint(t *testing.T) {
	k := testKey(t)
	c := testChallenge(t, "8.8.8.8:443", 9)
	sig, err := Answer(k, "8.8.8.8:443", map[uint64]bool{9: true}, c)
	if err != nil {
		t.Fatal(err)
	}
	if err := Verify(k.PublicKey(), c, sig); err != nil {
		t.Fatalf("an honest answer must verify: %v", err)
	}
}

func TestTheResponderSignsOnlyItsOwnAddressAndLeases(t *testing.T) {
	k := testKey(t)
	c := testChallenge(t, "8.8.8.8:443", 9)
	if _, err := Answer(k, "1.1.1.1:443", map[uint64]bool{9: true}, c); !errors.Is(err, ErrProofRefused) {
		t.Fatalf("a foreign address must be refused, got %v", err)
	}
	if _, err := Answer(k, "8.8.8.8:443", map[uint64]bool{10: true}, c); !errors.Is(err, ErrProofRefused) {
		t.Fatalf("a foreign lease must be refused, got %v", err)
	}
}

func TestAnAnswerDoesNotProveAnyOtherChallenge(t *testing.T) {
	k := testKey(t)
	c := testChallenge(t, "8.8.8.8:443", 9)
	sig, _ := Answer(k, "8.8.8.8:443", map[uint64]bool{9: true}, c)

	mutations := map[string]func(Challenge) Challenge{
		"fresh nonce (replay)": func(x Challenge) Challenge { x.Nonce[0] ^= 1; return x },
		"other genesis":        func(x Challenge) Challenge { x.Genesis[0] ^= 1; return x },
		"other account":        func(x Challenge) Challenge { x.Account[0] ^= 1; return x },
		"other lease":          func(x Challenge) Challenge { x.Lease++; return x },
		"other block":          func(x Challenge) Challenge { x.FinalizedBlock++; return x },
		"other block hash":     func(x Challenge) Challenge { x.FinalizedBlockHash[0] ^= 1; return x },
		"other address":        func(x Challenge) Challenge { x.Address = "8.8.4.4:443"; return x },
	}
	for name, mut := range mutations {
		if err := Verify(k.PublicKey(), mut(c), sig); !errors.Is(err, ErrProofRefused) {
			t.Errorf("%s: a proof must not transfer, got %v", name, err)
		}
	}
}

func TestAnotherKeyCannotProve(t *testing.T) {
	k := testKey(t)
	other, _ := compositesig.NewPrivateKey(compositesig.Composite65, bytes.Repeat([]byte{9}, compositesig.SeedSize))
	c := testChallenge(t, "8.8.8.8:443", 9)
	sig, _ := Answer(other, "8.8.8.8:443", map[uint64]bool{9: true}, c)
	if err := Verify(k.PublicKey(), c, sig); !errors.Is(err, ErrProofRefused) {
		t.Fatalf("a signature by another key must be refused, got %v", err)
	}
}

// The probe runs over one connection: the challenge goes out and the answer
// comes back on the same connection. A responder on a different connection is
// not an answer.
func TestProbeReadsTheAnswerOnTheSameConnection(t *testing.T) {
	k := testKey(t)
	c := testChallenge(t, "8.8.8.8:443", 9)
	client, server := net.Pipe()
	defer client.Close()
	go func() {
		defer server.Close()
		l := make([]byte, 2)
		_, _ = readFull(server, l)
		msg := make([]byte, binary.BigEndian.Uint16(l))
		_, _ = readFull(server, msg)
		sig, _ := k.Sign(ProofContext, msg)
		out := make([]byte, 2, 2+len(sig))
		binary.BigEndian.PutUint16(out, uint16(len(sig)))
		_, _ = server.Write(append(out, sig...))
	}()
	if err := Probe(context.Background(), client, k.PublicKey(), c, 2*time.Second); err != nil {
		t.Fatalf("an honest responder on the connection must pass: %v", err)
	}
}

func TestProbeRefusesASilentResponder(t *testing.T) {
	k := testKey(t)
	c := testChallenge(t, "8.8.8.8:443", 9)
	client, server := net.Pipe()
	defer client.Close()
	go func() {
		defer server.Close()
		l := make([]byte, 2)
		_, _ = readFull(server, l)
		msg := make([]byte, binary.BigEndian.Uint16(l))
		_, _ = readFull(server, msg)
		time.Sleep(500 * time.Millisecond) // read the challenge, then say nothing
	}()
	if err := Probe(context.Background(), client, k.PublicKey(), c, 200*time.Millisecond); !errors.Is(err, ErrProofRefused) {
		t.Fatalf("no answer must be refused, got %v", err)
	}
}

func readFull(c net.Conn, b []byte) (int, error) {
	n := 0
	for n < len(b) {
		m, err := c.Read(b[n:])
		n += m
		if err != nil {
			return n, err
		}
	}
	return n, nil
}
