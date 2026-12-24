package ingressrelay

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"
)

// The frame vector (RW4): the Agent's set, remove and check frames as the relay reads them, with
// the container as a literal ip:port. The Rust side reads the same file.
const framesVectorPath = "testdata/relay-frames-v1.json"

type framesVector struct {
	SeedHex   string `json:"seed_hex"`
	SetHex    string `json:"set_frame_hex"`
	SetJSON   string `json:"set_body_json"`
	RemoveHex string `json:"remove_frame_hex"`
	CheckHex  string `json:"check_frame_hex"`
	Container string `json:"container"`
}

func buildFrames(t *testing.T) framesVector {
	t.Helper()
	seed := make([]byte, 32)
	for i := range seed {
		seed[i] = 0x61 + byte(i)
	}
	pub := ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey)
	var genesis, provider, gw, digest [32]byte
	for i := range genesis {
		genesis[i] = 0x10 + byte(i)
		provider[i] = 0x40 + byte(i)
		gw[i] = 0x70 + byte(i)
		digest[i] = 0xa0 + byte(i)
	}
	line := Line{
		Lease: 9, HostPort: "203.0.113.7:20443", Container: "10.88.0.5:8080", ContainerID: "c-9",
		ContainerPort: 8080, Genesis: genesis, Provider: provider, Gateway: gw,
		GatewayKey: pub, Digest: digest, Expires: 1798003600,
	}
	var set, remove, check bytes.Buffer
	if err := WriteSet(&set, line); err != nil {
		t.Fatal(err)
	}
	if err := WriteRemove(&remove, 9, gw); err != nil {
		t.Fatal(err)
	}
	if err := writeFrame(&check, wireMsg{Op: "check", ID: 1, Lease: 9, ContainerID: "c-9", ContainerAddr: "10.88.0.5:8080"}); err != nil {
		t.Fatal(err)
	}
	body := set.Bytes()[4:]
	return framesVector{
		SeedHex: hex.EncodeToString(seed), SetHex: hex.EncodeToString(set.Bytes()), SetJSON: string(body),
		RemoveHex: hex.EncodeToString(remove.Bytes()), CheckHex: hex.EncodeToString(check.Bytes()),
		Container: line.Container,
	}
}

// TestWriteFramesVector regenerates the vector when OPENINFRA_WRITE_FRAMES_VECTOR=1.
func TestWriteFramesVector(t *testing.T) {
	if os.Getenv("OPENINFRA_WRITE_FRAMES_VECTOR") != "1" {
		t.Skip("set OPENINFRA_WRITE_FRAMES_VECTOR=1 to regenerate")
	}
	out, _ := json.MarshalIndent(buildFrames(t), "", "  ")
	if err := os.WriteFile(framesVectorPath, append(out, '\n'), 0o644); err != nil {
		t.Fatal(err)
	}
}

// The committed vector is reproduced, and the frames read back to the same line.
func TestTheCommittedFramesVectorIsReproduced(t *testing.T) {
	raw, err := os.ReadFile(framesVectorPath)
	if err != nil {
		t.Fatal(err)
	}
	var v framesVector
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	if want := buildFrames(t); v != want {
		t.Fatalf("committed frames differ from their encoding:\n got %+v\nwant %+v", v, want)
	}
	set, _ := hex.DecodeString(v.SetHex)
	m, err := readFrame(bytes.NewReader(set))
	if err != nil || m.Op != "set" || m.Line == nil {
		t.Fatalf("set frame does not read: %v", err)
	}
	l, err := lineFromWire(*m.Line)
	if err != nil {
		t.Fatal(err)
	}
	if l.Container != v.Container || l.Expires != 1798003600 || l.ContainerPort != 8080 {
		t.Fatalf("set frame reads as %+v", l)
	}
}
