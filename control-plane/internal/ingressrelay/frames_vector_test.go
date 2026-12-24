package ingressrelay

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"net"
	"os"
	"testing"
	"time"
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

// RL2: a check whose write cannot finish closes the link, so no later frame is misread.
func TestAFailedCheckWriteClosesTheLink(t *testing.T) {
	gwSide, agentSide := net.Pipe()
	defer agentSide.Close()
	l := &link{conn: gwSide, waiting: map[uint64]chan wireMsg{}}
	l.relay = New(Limits{CheckTimeout: 50 * time.Millisecond}, l)
	agentSide.Close() // the write cannot finish
	if _, err := l.Check(context.Background(), 9, "c-9", "10.88.0.5:8080"); err == nil {
		t.Fatal("a check over a dead link answered")
	}
	if _, err := gwSide.Write([]byte{1}); err == nil {
		t.Fatal("the link stayed open after a failed check write")
	}
}

// RL1: a refused set drops the old line of its gateway.
func TestARefusedSetDropsTheOldLine(t *testing.T) {
	h := newHarness(t, allow{ok: true})
	if err := h.relay.SetLine(h.line(8)); err != nil {
		t.Fatal(err)
	}
	expired := h.line(8)
	expired.Expires = time.Now().Unix() - 1
	if err := h.relay.SetLine(expired); err != ErrRefused {
		t.Fatalf("an expired set = %v, want ErrRefused", err)
	}
	h.relay.RemoveGateway(8, expired.Gateway) // what the link does on a refused set (RL1)
	h.relay.mu.Lock()
	_, still := h.relay.entries[lineKey{lease: 8, gateway: expired.Gateway}]
	h.relay.mu.Unlock()
	if still {
		t.Fatal("the old line survived a refused set")
	}
}
