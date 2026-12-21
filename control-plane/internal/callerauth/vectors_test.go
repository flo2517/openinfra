package callerauth

import (
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"
)

// vectorsPath is shared with the Rust verifier, which reads the same file.
const vectorsPath = "testdata/vectors.json"

type vectorCase struct {
	Name        string `json:"name"`
	GenesisHash string `json:"genesis_hash"`
	Account     string `json:"account"`
	LeaseID     uint64 `json:"lease_id"`
	Nonce       string `json:"nonce"`
	ExpiresAt   uint64 `json:"expires_at"`
	Body        string `json:"body"`
	Signature   string `json:"signature"`
	Digest      string `json:"digest"`
	Valid       bool   `json:"valid"`
}

type vectorFile struct {
	Cases []vectorCase `json:"cases"`
}

func fixedKey(seedByte byte) ed25519.PrivateKey {
	seed := make([]byte, ed25519.SeedSize)
	for i := range seed {
		seed[i] = seedByte
	}
	return ed25519.NewKeyFromSeed(seed)
}

// buildVectors is deterministic: fixed seeds, fixed nonces, fixed clock.
func buildVectors(t *testing.T) vectorFile {
	t.Helper()
	genesis := [32]byte{}
	for i := range genesis {
		genesis[i] = 0x11
	}
	otherGenesis := [32]byte{}
	for i := range otherGenesis {
		otherGenesis[i] = 0x22
	}
	var nonce [NonceLen]byte
	for i := range nonce {
		nonce[i] = 0x33
	}
	body := []byte(`{"op":"invoke","fn":"hello"}`)
	priv := fixedKey(0x01)
	base, err := Sign(priv, genesis, 7, nonce, 1_900_000_000, body)
	if err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name    string
		genesis [32]byte
		req     Request
		body    []byte
	}{
		{"valid", genesis, base, body},
		{"body_changed", genesis, base, []byte(`{"op":"invoke","fn":"bye"}`)},
		{"lease_changed", genesis, func() Request { r := base; r.LeaseID = 8; return r }(), body},
		{"expiry_changed", genesis, func() Request { r := base; r.ExpiresAt++; return r }(), body},
		{"nonce_changed", genesis, func() Request { r := base; r.Nonce[0] ^= 1; return r }(), body},
		{"other_chain_genesis", otherGenesis, base, body},
		{"other_account", genesis, func() Request {
			r := base
			other := fixedKey(0x02)
			copy(r.Account[:], other.Public().(ed25519.PublicKey))
			return r
		}(), body},
	}

	var out vectorFile
	for _, c := range cases {
		digest := Digest(c.genesis, c.req.LeaseID, c.req.Nonce, c.req.ExpiresAt, c.body)
		valid := Verify(c.req, c.genesis, c.body) == nil
		out.Cases = append(out.Cases, vectorCase{
			Name:        c.name,
			GenesisHash: hex.EncodeToString(c.genesis[:]),
			Account:     hex.EncodeToString(c.req.Account[:]),
			LeaseID:     c.req.LeaseID,
			Nonce:       hex.EncodeToString(c.req.Nonce[:]),
			ExpiresAt:   c.req.ExpiresAt,
			Body:        hex.EncodeToString(c.body),
			Signature:   hex.EncodeToString(c.req.Signature),
			Digest:      hex.EncodeToString(digest[:]),
			Valid:       valid,
		})
	}
	return out
}

func TestVectorsMatchCheckedInFile(t *testing.T) {
	got := buildVectors(t)
	if os.Getenv("UPDATE_CALLERAUTH_VECTORS") == "1" {
		data, err := json.MarshalIndent(got, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(vectorsPath, append(data, '\n'), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	raw, err := os.ReadFile(vectorsPath)
	if err != nil {
		t.Fatalf("read vectors: %v", err)
	}
	var want vectorFile
	if err := json.Unmarshal(raw, &want); err != nil {
		t.Fatalf("parse vectors: %v", err)
	}
	if len(want.Cases) != len(got.Cases) {
		t.Fatalf("vector count: file %d, built %d", len(want.Cases), len(got.Cases))
	}
	for i := range got.Cases {
		if want.Cases[i] != got.Cases[i] {
			t.Errorf("case %q drifted from %s; regenerate with UPDATE_CALLERAUTH_VECTORS=1", got.Cases[i].Name, vectorsPath)
		}
	}
}

func TestValidVectorVerifies(t *testing.T) {
	v := buildVectors(t)
	if !v.Cases[0].Valid {
		t.Fatal("the valid case does not verify")
	}
	for _, c := range v.Cases[1:] {
		if c.Valid {
			t.Errorf("case %q should not verify", c.Name)
		}
	}
}

func TestSignRejectsWrongKeyLength(t *testing.T) {
	var nonce [NonceLen]byte
	if _, err := Sign(ed25519.PrivateKey{1, 2, 3}, [32]byte{}, 1, nonce, 1, nil); err == nil {
		t.Fatal("a short private key was accepted")
	}
}

func TestVerifyRefusesOtherSchemeTag(t *testing.T) {
	genesis := [32]byte{}
	var nonce [NonceLen]byte
	req, err := Sign(fixedKey(0x01), genesis, 1, nonce, 10, []byte("x"))
	if err != nil {
		t.Fatal(err)
	}
	req.Signature[0] = 1
	if err := Verify(req, genesis, []byte("x")); err == nil {
		t.Fatal("an Sr25519 tag was accepted by the Ed25519 verifier")
	}
}
