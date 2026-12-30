package envelopesig

import (
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

// ingressFrameVector is the committed cross-language vector for an ingress frame. The Rust
// side (agent-chain, ingress_slots) verifies it.
type ingressFrameVector struct {
	Seed     string `json:"seed"`
	Consumer string `json:"consumer"`
	Genesis  string `json:"genesis"`
	Lease    uint64 `json:"lease"`
	Slot     uint8  `json:"slot"`
	Revision uint64 `json:"revision"`
	NotAfter uint64 `json:"not_after"`
	Sealed   string `json:"sealed"`
	Frame    string `json:"frame"`
}

func ingressVectorInputs() (seed []byte, genesis [32]byte, sealed []byte) {
	seed = make([]byte, 32)
	for i := range seed {
		seed[i] = byte(i + 1)
	}
	for i := range genesis {
		genesis[i] = 0xa5
	}
	sealed = make([]byte, 96)
	for i := range sealed {
		sealed[i] = byte(0x30 + i)
	}
	return seed, genesis, sealed
}

// TestWriteIngressFrameVector regenerates testdata/ingress-frame-go.json when
// OPENINFRA_WRITE_INGRESS_FRAME_VECTOR=1 is set.
func TestWriteIngressFrameVector(t *testing.T) {
	if os.Getenv("OPENINFRA_WRITE_INGRESS_FRAME_VECTOR") != "1" {
		t.Skip("set OPENINFRA_WRITE_INGRESS_FRAME_VECTOR=1 to regenerate")
	}
	seed, genesis, sealed := ingressVectorInputs()
	key := ed25519.NewKeyFromSeed(seed)
	v := ingressFrameVector{
		Seed:     hex.EncodeToString(seed),
		Consumer: hex.EncodeToString(key.Public().(ed25519.PublicKey)),
		Genesis:  hex.EncodeToString(genesis[:]),
		Lease:    9, Slot: 2, Revision: 3, NotAfter: 1_900_000_000,
		Sealed: hex.EncodeToString(sealed),
	}
	frame := SignIngressFrame(key, genesis, v.Lease, v.Slot, v.Revision, v.NotAfter, sealed)
	v.Frame = hex.EncodeToString(frame)
	out, _ := json.MarshalIndent(v, "", "  ")
	if err := os.WriteFile(filepath.Join("testdata", "ingress-frame-go.json"), append(out, '\n'), 0o644); err != nil {
		t.Fatal(err)
	}
}

// TestIngressFrameVectorIsCommitted checks the committed vector against the code.
func TestIngressFrameVectorIsCommitted(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("testdata", "ingress-frame-go.json"))
	if err != nil {
		t.Fatal(err)
	}
	var v ingressFrameVector
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	seed, genesis, sealed := ingressVectorInputs()
	key := ed25519.NewKeyFromSeed(seed)
	frame := SignIngressFrame(key, genesis, v.Lease, v.Slot, v.Revision, v.NotAfter, sealed)
	if hex.EncodeToString(frame) != v.Frame {
		t.Fatal("the committed frame does not match the code")
	}
	if _, ok := VerifyIngressFrame(genesis, v.Lease, [32]byte(key.Public().(ed25519.PublicKey)), frame); !ok {
		t.Fatal("the committed frame does not verify")
	}
}
