package providerjoin

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"
)

// The join vectors that the Agent is tested against (formats §5). The Control Plane writes them, and the Agent reads the
// same file, so the Agent's signed bytes are checked against the Control Plane's JoinMessage and not against itself.
// Regenerate with OPENINFRA_REGENERATE_A3_FORMATS=1 only when the format itself changes.
const a3FormatsPath = "../../testdata/a3-formats.json"

type a3JoinVector struct {
	Name               string `json:"name"`
	ChainGenesis       string `json:"chain_genesis"`
	ChallengeNonce     string `json:"challenge_nonce"`
	Account            string `json:"account"`
	PublicKey          string `json:"public_key"`
	Rotations          uint64 `json:"rotations"`
	JoinVersion        uint32 `json:"join_version"`
	CompositePublicKey string `json:"composite_public_key"`
	TLSPublicKey       string `json:"tls_public_key"`
	AgentEndpoint      string `json:"agent_endpoint"`
	SignedMessage      string `json:"signed_message"`
}

type a3Formats struct {
	Format                string         `json:"format"`
	JoinDomain            string         `json:"join_domain"`
	CompositeContext      string         `json:"composite_context"`
	BoundCompositeContext string         `json:"bound_composite_context"`
	JoinVectors           []a3JoinVector `json:"joins"`
}

func a3Hex(value []byte) string { return hex.EncodeToString(value) }

func fill(b byte) []byte { return bytes.Repeat([]byte{b}, 32) }

func a3JoinCases() []a3JoinVector {
	cases := []struct {
		name      string
		rotations uint64
		composite []byte
		tls       []byte
		endpoint  string
		key       byte
	}{
		{"unrotated, no composite key, no TLS key, no endpoint", 0, nil, nil, "", 0x33},
		{"rotated, composite key, TLS key, endpoint", 7, bytes.Repeat([]byte{0x55}, 64), fill(0x66), "https://agent.test:8443", 0x44},
		{"largest counter, TLS key, endpoint", 4294967295, nil, fill(0x66), "https://agent.test:1", 0x33},
	}
	var vectors []a3JoinVector
	for _, c := range cases {
		account := fill(0x33)
		key := fill(c.key)
		challenge := Challenge{
			Nonce: fill(0x22), Account: account, PublicKey: key, Rotations: c.rotations, JoinVersion: joinVersion,
			CompositePublicKey: c.composite, AgentEndpoint: c.endpoint,
		}
		message := JoinMessage([32]byte(fill(0x11)), challenge, c.tls)
		vectors = append(vectors, a3JoinVector{
			Name: c.name, ChainGenesis: a3Hex(fill(0x11)), ChallengeNonce: a3Hex(fill(0x22)), Account: a3Hex(account),
			PublicKey: a3Hex(key), Rotations: c.rotations, JoinVersion: joinVersion,
			CompositePublicKey: a3Hex(c.composite), TLSPublicKey: a3Hex(c.tls), AgentEndpoint: c.endpoint,
			SignedMessage: a3Hex(message),
		})
	}
	return vectors
}

func TestA3FormatsVectorsMatchJoinMessage(t *testing.T) {
	if os.Getenv("OPENINFRA_REGENERATE_A3_FORMATS") == "1" {
		file := a3Formats{
			Format:                "openinfra/a3-formats/v1",
			JoinDomain:            a3Hex([]byte(joinDomain)),
			CompositeContext:      JoinCompositeContext,
			BoundCompositeContext: JoinBoundCompositeContext,
			JoinVectors:           a3JoinCases(),
		}
		encoded, err := json.MarshalIndent(file, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(a3FormatsPath, append(encoded, '\n'), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	raw, err := os.ReadFile(a3FormatsPath)
	if err != nil {
		t.Fatalf("read vectors: %v", err)
	}
	var file a3Formats
	if err := json.Unmarshal(raw, &file); err != nil {
		t.Fatalf("parse vectors: %v", err)
	}
	if file.JoinDomain != a3Hex([]byte(joinDomain)) || file.CompositeContext != JoinCompositeContext || file.BoundCompositeContext != JoinBoundCompositeContext {
		t.Fatal("the vectors name a different domain or context than the code")
	}
	if len(file.JoinVectors) != len(a3JoinCases()) {
		t.Fatalf("vectors = %d, want %d: regenerate with OPENINFRA_REGENERATE_A3_FORMATS=1", len(file.JoinVectors), len(a3JoinCases()))
	}
	for _, v := range file.JoinVectors {
		genesis, _ := hex.DecodeString(v.ChainGenesis)
		nonce, _ := hex.DecodeString(v.ChallengeNonce)
		account, _ := hex.DecodeString(v.Account)
		key, _ := hex.DecodeString(v.PublicKey)
		composite, _ := hex.DecodeString(v.CompositePublicKey)
		tls, _ := hex.DecodeString(v.TLSPublicKey)
		want, _ := hex.DecodeString(v.SignedMessage)
		var genesisArray [32]byte
		copy(genesisArray[:], genesis)
		got := JoinMessage(genesisArray, Challenge{
			Nonce: nonce, Account: account, PublicKey: key, Rotations: v.Rotations, JoinVersion: v.JoinVersion,
			CompositePublicKey: composite, AgentEndpoint: v.AgentEndpoint,
		}, tls)
		if len(want) != len(joinDomain)+32*7+12 {
			t.Fatalf("%s: vector length = %d, want %d", v.Name, len(want), len(joinDomain)+32*7+12)
		}
		if !bytes.Equal(got, want) {
			t.Fatalf("%s: JoinMessage = %x, vector = %x", v.Name, got, want)
		}
	}
}
