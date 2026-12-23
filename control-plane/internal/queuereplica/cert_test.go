package queuereplica

import (
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"testing"
	"time"
)

var (
	genesis  = [32]byte{0x67, 0x01}
	provider = [32]byte{0xaa, 0x10}
	issued   = time.Unix(1_800_000_000, 0)
)

func keyFromSeed(seed byte) (ed25519.PrivateKey, [32]byte) {
	var s [32]byte
	s[0] = seed
	priv := ed25519.NewKeyFromSeed(s[:])
	var pub [32]byte
	copy(pub[:], priv.Public().(ed25519.PublicKey))
	return priv, pub
}

// sign returns a certificate signed by the provider key.
func sign(priv ed25519.PrivateKey, c Certificate) Certificate {
	c.Signature = [64]byte{}
	copy(c.Signature[:], ed25519.Sign(priv, Message(c)))
	return c
}

func base(node [32]byte) Certificate {
	return Certificate{Genesis: genesis, Provider: provider, NodeKey: node, Purpose: Purpose,
		IssuedAt: uint64(issued.Unix()), NotAfter: uint64(issued.Add(MaxValidity).Unix())}
}

func TestValidCertificateVerifies(t *testing.T) {
	priv, pub := keyFromSeed(1)
	node := [32]byte{0x22}
	c := sign(priv, base(node))
	if err := Verify(c, genesis, provider, pub, issued.Add(time.Hour)); err != nil {
		t.Fatalf("a valid certificate must verify: %v", err)
	}
}

// Each field the certificate binds must be checked: another chain, another provider,
// another purpose, a key the provider did not sign, a changed node key.
func TestCertificateRefusals(t *testing.T) {
	priv, pub := keyFromSeed(1)
	node := [32]byte{0x22}
	now := issued.Add(time.Hour)
	c := sign(priv, base(node))
	cases := map[string]func() error{
		"another chain": func() error {
			return Verify(c, [32]byte{0x67, 0x02}, provider, pub, now)
		},
		"another provider": func() error {
			return Verify(c, genesis, [32]byte{0xbb}, pub, now)
		},
		"another purpose": func() error {
			d := c
			d.Purpose = "storage"
			return Verify(sign(priv, d), genesis, provider, pub, now)
		},
		"rotated provider key": func() error {
			_, other := keyFromSeed(2)
			return Verify(c, genesis, provider, other, now)
		},
		"changed node key": func() error {
			d := c
			d.NodeKey[0] ^= 1
			return Verify(d, genesis, provider, pub, now)
		},
		"valid longer than 30 days": func() error {
			d := base(node)
			d.NotAfter = d.IssuedAt + uint64((MaxValidity+time.Hour)/time.Second)
			return Verify(sign(priv, d), genesis, provider, pub, now)
		},
		"valid for 2^55 seconds (wraps a Duration)": func() error {
			d := base(node)
			d.NotAfter = d.IssuedAt + 1<<55
			return Verify(sign(priv, d), genesis, provider, pub, now)
		},
		"expired": func() error {
			return Verify(c, genesis, provider, pub, issued.Add(MaxValidity+time.Second))
		},
		"not yet issued": func() error {
			return Verify(c, genesis, provider, pub, issued.Add(-time.Second))
		},
	}
	for name, run := range cases {
		if err := run(); !errors.Is(err, ErrInvalid) {
			t.Fatalf("%s must be refused, got %v", name, err)
		}
	}
}

// The shared vector fixes the certificate bytes. The Rust signer must reproduce
// message_hex and verify signature_hex under the same provider key.
func TestCertificateVector(t *testing.T) {
	raw, err := os.ReadFile("testdata/replica-cert-vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var vec struct {
		Cases []struct {
			Genesis, Provider, NodeKey, ProviderPub, MessageHex, SignatureHex string
			IssuedAt, NotAfter                                                uint64
		} `json:"cases"`
	}
	if err := json.Unmarshal(raw, &vec); err != nil {
		t.Fatal(err)
	}
	for i, v := range vec.Cases {
		var c Certificate
		dec := func(s string) [32]byte {
			b, err := hex.DecodeString(s)
			if err != nil || len(b) != 32 {
				t.Fatalf("case %d: bad 32-byte hex", i)
			}
			var out [32]byte
			copy(out[:], b)
			return out
		}
		c.Genesis, c.Provider, c.NodeKey = dec(v.Genesis), dec(v.Provider), dec(v.NodeKey)
		c.Purpose, c.IssuedAt, c.NotAfter = Purpose, v.IssuedAt, v.NotAfter
		if got := hex.EncodeToString(Message(c)); got != v.MessageHex {
			t.Fatalf("case %d: message %s, want %s", i, got, v.MessageHex)
		}
		sig, _ := hex.DecodeString(v.SignatureHex)
		copy(c.Signature[:], sig)
		if err := Verify(c, c.Genesis, c.Provider, dec(v.ProviderPub), issued.Add(time.Hour)); err != nil {
			t.Fatalf("case %d: vector signature must verify: %v", i, err)
		}
	}
}
