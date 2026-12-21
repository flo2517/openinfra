package callerauth

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"

	schnorrkel "github.com/ChainSafe/go-schnorrkel"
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

func TestVerifyRefusesEd25519SignatureUnderSr25519Tag(t *testing.T) {
	genesis := [32]byte{}
	var nonce [NonceLen]byte
	req, err := Sign(fixedKey(0x01), genesis, 1, nonce, 10, []byte("x"))
	if err != nil {
		t.Fatal(err)
	}
	req.Signature[0] = SchemeSr25519
	if err := Verify(req, genesis, []byte("x")); err == nil {
		t.Fatal("an Ed25519 signature was accepted under the Sr25519 tag")
	}
}

func TestVerifyRefusesUnknownSchemeTag(t *testing.T) {
	genesis := [32]byte{}
	var nonce [NonceLen]byte
	req, err := Sign(fixedKey(0x01), genesis, 1, nonce, 10, []byte("x"))
	if err != nil {
		t.Fatal(err)
	}
	req.Signature[0] = 9
	if err := Verify(req, genesis, []byte("x")); err == nil {
		t.Fatal("an unknown scheme tag was accepted")
	}
}

// sr25519VectorsPath is read by the Rust verifier as well. The keys are
// random, so this file is written once with UPDATE_CALLERAUTH_VECTORS=1 and
// then checked, not regenerated, by the tests.
const sr25519VectorsPath = "testdata/vectors-sr25519.json"

type sr25519Case struct {
	Name        string `json:"name"`
	Account     string `json:"account"`
	LeaseID     uint64 `json:"lease_id"`
	Nonce       string `json:"nonce"`
	ExpiresAt   uint64 `json:"expires_at"`
	GenesisHash string `json:"genesis_hash"`
	Body        string `json:"body"`
	Signature   string `json:"signature"`
	Digest      string `json:"digest"`
	Valid       bool   `json:"valid"`
}

type sr25519File struct {
	Cases []sr25519Case `json:"cases"`
}

func toCase(name string, req Request, genesis [32]byte, body []byte, valid bool) sr25519Case {
	digest := Digest(genesis, req.LeaseID, req.Nonce, req.ExpiresAt, body)
	return sr25519Case{
		Name:        name,
		Account:     hex.EncodeToString(req.Account[:]),
		LeaseID:     req.LeaseID,
		Nonce:       hex.EncodeToString(req.Nonce[:]),
		ExpiresAt:   req.ExpiresAt,
		GenesisHash: hex.EncodeToString(genesis[:]),
		Body:        hex.EncodeToString(body),
		Signature:   hex.EncodeToString(req.Signature),
		Digest:      hex.EncodeToString(digest[:]),
		Valid:       valid,
	}
}

func TestSr25519VectorsVerifyInGo(t *testing.T) {
	genesis := [32]byte{0x11}
	var nonce [NonceLen]byte
	nonce[0] = 0x44
	body := []byte(`{"op":"invoke","fn":"hello"}`)
	if os.Getenv("UPDATE_CALLERAUTH_VECTORS") == "1" {
		sk, _, err := schnorrkel.GenerateKeypair()
		if err != nil {
			t.Fatal(err)
		}
		base, err := SignSr25519(sk, genesis, 7, nonce, 1_900_000_000, body)
		if err != nil {
			t.Fatal(err)
		}
		tampered := base
		tampered.LeaseID = 8
		file := sr25519File{Cases: []sr25519Case{
			toCase("valid", base, genesis, body, true),
			toCase("lease_changed", tampered, genesis, body, false),
			toCase("body_changed", base, genesis, []byte(`{"op":"invoke","fn":"bye"}`), false),
		}}
		data, err := json.MarshalIndent(file, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(sr25519VectorsPath, append(data, '\n'), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	raw, err := os.ReadFile(sr25519VectorsPath)
	if err != nil {
		t.Fatalf("read sr25519 vectors: %v", err)
	}
	var file sr25519File
	if err := json.Unmarshal(raw, &file); err != nil {
		t.Fatalf("parse sr25519 vectors: %v", err)
	}
	for _, c := range file.Cases {
		var req Request
		acc, _ := hex.DecodeString(c.Account)
		copy(req.Account[:], acc)
		req.LeaseID = c.LeaseID
		n, _ := hex.DecodeString(c.Nonce)
		copy(req.Nonce[:], n)
		req.ExpiresAt = c.ExpiresAt
		req.Signature, _ = hex.DecodeString(c.Signature)
		g, _ := hex.DecodeString(c.GenesisHash)
		var gh [32]byte
		copy(gh[:], g)
		b, _ := hex.DecodeString(c.Body)
		req.BodyHash = sha256.Sum256(b)
		got := Verify(req, gh, b) == nil
		if got != c.Valid {
			t.Errorf("sr25519 case %q: verify=%v, file says %v", c.Name, got, c.Valid)
		}
	}
}
