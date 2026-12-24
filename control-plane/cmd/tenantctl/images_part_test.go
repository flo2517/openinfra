package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/binary"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/openinfra/network/internal/envelopesig"
	"github.com/openinfra/network/internal/hybridkem"
)

// The part's HPKE info is the domain, the genesis, then the lease id little-endian, so the
// Agent opens it with the same bytes.
func TestLayersPartInfoLayout(t *testing.T) {
	genesis := [32]byte{0xaa}
	info := layersPartInfo(genesis, 7)
	want := append([]byte("openinfra-image-layers-part-v1\x00"), genesis[:]...)
	want = binary.LittleEndian.AppendUint64(want, 7)
	if !bytes.Equal(info, want) {
		t.Fatalf("info = %x, want %x", info, want)
	}
}

// A sealed part opens with the Agent's key under the lease's info, and not for another lease.
func TestLayersPartSealOpensOnlyForItsLease(t *testing.T) {
	pub, priv, err := hybridkem.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	genesis := [32]byte{0x11}
	plain := []byte(`{"grant":"00"}`)
	sealed, err := hybridkem.Seal(pub, layersPartInfo(genesis, 9), plain)
	if err != nil {
		t.Fatal(err)
	}
	opened, err := hybridkem.Open(priv, layersPartInfo(genesis, 9), sealed)
	if err != nil || !bytes.Equal(opened, plain) {
		t.Fatalf("open for its lease: %v %q", err, opened)
	}
	if _, err := hybridkem.Open(priv, layersPartInfo(genesis, 10), sealed); err == nil {
		t.Fatal("the part opened for another lease")
	}
}

// The frame is signed by the consumer over the lease's genesis, lease, not_after and the sealed
// part; the PUT header is signed over the frame. Both verify with the consumer's key only.
func TestLayersFrameAndPutVerifyForTheConsumer(t *testing.T) {
	seed := bytes.Repeat([]byte{0x42}, 32)
	key := ed25519.NewKeyFromSeed(seed)
	var consumer [32]byte
	copy(consumer[:], key.Public().(ed25519.PublicKey))
	genesis := [32]byte{0x5a}
	sealed := []byte("sealed-bytes")
	frame := envelopesig.SignLayersFrame(key, genesis, 3, 1000, sealed)
	if _, _, ok := envelopesig.VerifyLayersFrame(genesis, 3, frame, consumer); !ok {
		t.Fatal("the frame does not verify for its consumer")
	}
	if _, _, ok := envelopesig.VerifyLayersFrame(genesis, 4, frame, consumer); ok {
		t.Fatal("the frame verifies for another lease")
	}
	put := envelopesig.SignLayersPut(key, genesis, 3, frame)
	if !envelopesig.VerifyLayersPut(genesis, 3, frame, consumer, put) {
		t.Fatal("the PUT header does not verify")
	}
}

// The part goes to the image-layers route of the lease, with the PUT signature header.
func TestPutLayersPartUsesTheImageLayersRoute(t *testing.T) {
	var gotPath, gotSig string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.Method + " " + r.URL.Path
		gotSig = r.Header.Get(envelopesig.SignatureHeader)
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()
	status, err := putLayersPart(context.Background(), server.Client(), server.URL+"/", 12, []byte("frame"), []byte{0x00, 0x01})
	if err != nil || status != http.StatusOK {
		t.Fatalf("put: %d %v", status, err)
	}
	if gotPath != "PUT /envelopes/12/image-layers" {
		t.Fatalf("route = %q", gotPath)
	}
	if gotSig != "0001" {
		t.Fatalf("signature header = %q", gotSig)
	}
}
