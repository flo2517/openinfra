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

// sr25519VectorsPath is read by the Rust verifier as well. The keys are
// random, so this file is written once with UPDATE_CALLERAUTH_VECTORS=1 and
// then checked, not regenerated, by the tests.
const sr25519VectorsPath = "testdata/vectors-sr25519.json"

type vectorCase struct {
	Name        string `json:"name"`
	GenesisHash string `json:"genesis_hash"`
	Provider    string `json:"provider"`
	Method      string `json:"method"`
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

type sr25519Case = vectorCase

type sr25519File struct {
	Cases []sr25519Case `json:"cases"`
}

func fixedKey(seedByte byte) ed25519.PrivateKey {
	seed := make([]byte, ed25519.SeedSize)
	for i := range seed {
		seed[i] = seedByte
	}
	return ed25519.NewKeyFromSeed(seed)
}

func filled(b byte) [32]byte {
	var out [32]byte
	for i := range out {
		out[i] = b
	}
	return out
}

// baseFixture is the request every vector case perturbs: fixed chain genesis,
// Agent provider, method, lease, nonce, expiry and body.
type baseFixture struct {
	genesis  [32]byte
	provider [32]byte
	method   string
	nonce    [NonceLen]byte
	expires  uint64
	body     []byte
}

func fixture() baseFixture {
	var nonce [NonceLen]byte
	for i := range nonce {
		nonce[i] = 0x33
	}
	return baseFixture{
		genesis:  filled(0x11),
		provider: filled(0x55),
		method:   "invoke",
		nonce:    nonce,
		expires:  1_900_000_000,
		body:     []byte(`{"op":"invoke","fn":"hello"}`),
	}
}

func toVectorCase(name string, req Request, genesis [32]byte, body []byte, valid bool) vectorCase {
	digest := Digest(genesis, req.Provider, req.Method, req.LeaseID, req.Nonce, req.ExpiresAt, body)
	return vectorCase{
		Name:        name,
		GenesisHash: hex.EncodeToString(genesis[:]),
		Provider:    hex.EncodeToString(req.Provider[:]),
		Method:      req.Method,
		Account:     hex.EncodeToString(req.Account[:]),
		LeaseID:     req.LeaseID,
		Nonce:       hex.EncodeToString(req.Nonce[:]),
		ExpiresAt:   req.ExpiresAt,
		Body:        hex.EncodeToString(body),
		Signature:   hex.EncodeToString(req.Signature),
		Digest:      hex.EncodeToString(digest[:]),
		Valid:       valid,
	}
}

// buildVectors is deterministic: fixed seeds, fixed nonces, fixed clock.
func buildVectors(t *testing.T) vectorFile {
	t.Helper()
	f := fixture()
	other := filled(0x22)
	priv := fixedKey(0x01)
	base, err := Sign(priv, f.genesis, f.provider, f.method, 7, f.nonce, f.expires, f.body)
	if err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name    string
		genesis [32]byte
		req     Request
		body    []byte
	}{
		{"valid", f.genesis, base, f.body},
		{"body_changed", f.genesis, base, []byte(`{"op":"invoke","fn":"bye"}`)},
		{"lease_changed", f.genesis, func() Request { r := base; r.LeaseID = 8; return r }(), f.body},
		{"expiry_changed", f.genesis, func() Request { r := base; r.ExpiresAt++; return r }(), f.body},
		{"nonce_changed", f.genesis, func() Request { r := base; r.Nonce[0] ^= 1; return r }(), f.body},
		{"other_chain_genesis", other, base, f.body},
		{"other_provider", f.genesis, func() Request { r := base; r.Provider = other; return r }(), f.body},
		{"method_changed", f.genesis, func() Request { r := base; r.Method = "queue.send"; return r }(), f.body},
		{"other_account", f.genesis, func() Request {
			r := base
			copy(r.Account[:], fixedKey(0x02).Public().(ed25519.PublicKey))
			return r
		}(), f.body},
	}

	var out vectorFile
	for _, c := range cases {
		valid := Verify(c.req, c.genesis, c.body) == nil
		out.Cases = append(out.Cases, toVectorCase(c.name, c.req, c.genesis, c.body, valid))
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

func TestSr25519VectorsVerifyInGo(t *testing.T) {
	f := fixture()
	if os.Getenv("UPDATE_CALLERAUTH_VECTORS") == "1" {
		sk, _, err := schnorrkel.GenerateKeypair()
		if err != nil {
			t.Fatal(err)
		}
		base, err := SignSr25519(sk, f.genesis, f.provider, f.method, 7, f.nonce, f.expires, f.body)
		if err != nil {
			t.Fatal(err)
		}
		lease := base
		lease.LeaseID = 8
		provider := base
		provider.Provider = filled(0x22)
		method := base
		method.Method = "queue.send"
		file := sr25519File{Cases: []sr25519Case{
			toVectorCase("valid", base, f.genesis, f.body, true),
			toVectorCase("lease_changed", lease, f.genesis, f.body, false),
			toVectorCase("body_changed", base, f.genesis, []byte(`{"op":"invoke","fn":"bye"}`), false),
			toVectorCase("other_provider", provider, f.genesis, f.body, false),
			toVectorCase("method_changed", method, f.genesis, f.body, false),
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
		prov, _ := hex.DecodeString(c.Provider)
		copy(req.Provider[:], prov)
		req.Method = c.Method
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

func TestSignRejectsWrongKeyLength(t *testing.T) {
	var nonce [NonceLen]byte
	if _, err := Sign(ed25519.PrivateKey{1, 2, 3}, [32]byte{}, [32]byte{}, "invoke", 1, nonce, 1, nil); err == nil {
		t.Fatal("a short private key was accepted")
	}
}

func TestSignRejectsEmptyOrLongMethod(t *testing.T) {
	var nonce [NonceLen]byte
	if _, err := Sign(fixedKey(0x01), [32]byte{}, [32]byte{}, "", 1, nonce, 1, nil); err == nil {
		t.Fatal("an empty method was accepted")
	}
	long := make([]byte, MaxMethodLen+1)
	if _, err := Sign(fixedKey(0x01), [32]byte{}, [32]byte{}, string(long), 1, nonce, 1, nil); err == nil {
		t.Fatal("a method longer than the bound was accepted")
	}
}

func TestVerifyRefusesEd25519SignatureUnderSr25519Tag(t *testing.T) {
	f := fixture()
	req, err := Sign(fixedKey(0x01), f.genesis, f.provider, f.method, 1, f.nonce, 10, f.body)
	if err != nil {
		t.Fatal(err)
	}
	req.Signature[0] = SchemeSr25519
	if err := Verify(req, f.genesis, f.body); err == nil {
		t.Fatal("an Ed25519 signature was accepted under the Sr25519 tag")
	}
}

func TestVerifyRefusesUnknownSchemeTag(t *testing.T) {
	f := fixture()
	req, err := Sign(fixedKey(0x01), f.genesis, f.provider, f.method, 1, f.nonce, 10, f.body)
	if err != nil {
		t.Fatal(err)
	}
	req.Signature[0] = 9
	if err := Verify(req, f.genesis, f.body); err == nil {
		t.Fatal("an unknown scheme tag was accepted")
	}
}
