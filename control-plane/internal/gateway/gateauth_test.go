package gateway

import (
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

type authVector struct {
	Seed      string `json:"seed"`
	Public    string `json:"public"`
	Account   string `json:"account"`
	Nonce     string `json:"nonce"`
	Genesis   string `json:"genesis"`
	Lease     uint64 `json:"lease"`
	Block     uint64 `json:"block"`
	BlockHash string `json:"block_hash"`
	Address   string `json:"address"`
	Expires   uint64 `json:"expires"`
	Message   string `json:"message"`
	Signature string `json:"signature"`
}

func fixedAuthChallenge(t *testing.T, v authVector) Challenge {
	t.Helper()
	c := Challenge{Lease: v.Lease, FinalizedBlock: v.Block, Address: v.Address}
	copy(c.Nonce[:], mustHex(t, v.Nonce))
	copy(c.Genesis[:], mustHex(t, v.Genesis))
	copy(c.Account[:], mustHex(t, v.Account))
	copy(c.FinalizedBlockHash[:], mustHex(t, v.BlockHash))
	return c
}

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// TestWriteGoAuthVector regenerates testdata/gateway-auth-go.json when
// OPENINFRA_WRITE_AUTH_VECTOR=1 is set. The Rust side verifies it.
func TestWriteGoAuthVector(t *testing.T) {
	if os.Getenv("OPENINFRA_WRITE_AUTH_VECTOR") != "1" {
		t.Skip("set OPENINFRA_WRITE_AUTH_VECTOR=1 to regenerate")
	}
	seed := make([]byte, 32)
	for i := range seed {
		seed[i] = 7
	}
	priv := ed25519.NewKeyFromSeed(seed)
	pub := priv.Public().(ed25519.PublicKey)
	v := authVector{
		Seed:      hex.EncodeToString(seed),
		Public:    hex.EncodeToString(pub),
		Account:   hex.EncodeToString(bytesN(9)),
		Nonce:     hex.EncodeToString(bytesN(1)),
		Genesis:   hex.EncodeToString(bytesN(2)),
		Lease:     9,
		Block:     10,
		BlockHash: hex.EncodeToString(bytesN(3)),
		Address:   "8.8.8.8:443",
		Expires:   1_800_000_000,
	}
	var acct [32]byte
	copy(acct[:], bytesN(9))
	c := fixedAuthChallenge(t, v)
	v.Message = hex.EncodeToString(ChallengeAuthMessage(acct, pub, v.Expires, c))
	v.Signature = hex.EncodeToString(SignChallenge(priv, acct, v.Expires, c))
	out, _ := json.MarshalIndent(v, "", "  ")
	if err := os.WriteFile(filepath.Join("testdata", "gateway-auth-go.json"), append(out, '\n'), 0o644); err != nil {
		t.Fatal(err)
	}
}

func bytesN(b byte) []byte {
	out := make([]byte, 32)
	for i := range out {
		out[i] = b
	}
	return out
}

// TestVerifiesTheGoAuthVector checks the vector is consistent with this code.
func TestVerifiesTheGoAuthVector(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("testdata", "gateway-auth-go.json"))
	if err != nil {
		t.Fatal(err)
	}
	var v authVector
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	var acct [32]byte
	copy(acct[:], mustHex(t, v.Account))
	c := fixedAuthChallenge(t, v)
	if err := VerifyChallengeAuth(mustHex(t, v.Public), acct, v.Expires, c, mustHex(t, v.Signature)); err != nil {
		t.Fatalf("own vector refused: %v", err)
	}
	other := append([]byte(nil), mustHex(t, v.Signature)...)
	other[0] ^= 1
	if err := VerifyChallengeAuth(mustHex(t, v.Public), acct, v.Expires, c, other); err == nil {
		t.Fatal("a flipped signature was accepted")
	}
	c.Nonce[0] ^= 1
	if err := VerifyChallengeAuth(mustHex(t, v.Public), acct, v.Expires, c, mustHex(t, v.Signature)); err == nil {
		t.Fatal("a signature was accepted for another nonce")
	}
}
