package mailbox

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"testing"
	"time"

	"github.com/openinfra/network/internal/envelopesig"
)

// layersVectorPath is the shared vector for the consumer-signed frame (ADR-077 Amendment 1, LY1).
// The Agent's agent-chain test reads the same file, so Go and Rust check the same bytes.
const layersVectorPath = "../../../provider-agent/crates/agent-chain/testdata/image-layers-frame.json"

type layersVector struct {
	Genesis   string `json:"genesis"`
	LeaseID   uint64 `json:"lease_id"`
	Consumer  string `json:"consumer"`
	NotAfter  uint64 `json:"not_after"`
	Sealed    string `json:"sealed"`
	Message   string `json:"message"`
	Signature string `json:"signature"`
	Frame     string `json:"frame"`
}

// buildLayersVector is the frame the vector pins: fixed key, fixed genesis, fixed bytes.
func buildLayersVector() layersVector {
	sealed := bytes.Repeat([]byte{0x5a}, 96)
	const notAfter = uint64(1_900_000_000)
	frame := envelopesig.SignLayersFrame(testKey(), testGenesis, 7, notAfter, sealed)
	signature, _, _, _ := envelopesig.SplitLayersFrame(frame)
	consumer := testConsumerAccount()
	return layersVector{
		Genesis:   hex.EncodeToString(testGenesis[:]),
		LeaseID:   7,
		Consumer:  hex.EncodeToString(consumer[:]),
		NotAfter:  notAfter,
		Sealed:    hex.EncodeToString(sealed),
		Message:   hex.EncodeToString(envelopesig.LayersFrameMessage(testGenesis, 7, notAfter, sealed)),
		Signature: hex.EncodeToString(signature),
		Frame:     hex.EncodeToString(frame),
	}
}

// TestWriteImageLayersFrameVector regenerates the shared vector when
// OPENINFRA_REGENERATE_IMAGE_LAYERS_FRAME=1 is set; otherwise it is skipped.
func TestWriteImageLayersFrameVector(t *testing.T) {
	if os.Getenv("OPENINFRA_REGENERATE_IMAGE_LAYERS_FRAME") != "1" {
		t.Skip("set OPENINFRA_REGENERATE_IMAGE_LAYERS_FRAME=1 to rewrite the shared vector")
	}
	out, err := json.MarshalIndent(buildLayersVector(), "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(layersVectorPath, append(out, '\n'), 0o644); err != nil {
		t.Fatal(err)
	}
}

// TestImageLayersFrameVectorIsCommitted pins the committed vector to the Go formula and
// checks the frame signature with the mailbox's verifier.
func TestImageLayersFrameVectorIsCommitted(t *testing.T) {
	raw, err := os.ReadFile(layersVectorPath)
	if err != nil {
		t.Fatalf("read the shared vector: %v", err)
	}
	var committed layersVector
	if err := json.Unmarshal(raw, &committed); err != nil {
		t.Fatalf("parse the shared vector: %v", err)
	}
	if committed != buildLayersVector() {
		t.Fatal("the shared vector is stale: run with OPENINFRA_REGENERATE_IMAGE_LAYERS_FRAME=1")
	}
	frame, _ := hex.DecodeString(committed.Frame)
	consumer := testConsumerAccount()
	notAfter, sealed, ok := envelopesig.VerifyLayersFrame(testGenesis, committed.LeaseID, frame, consumer)
	if !ok || notAfter != committed.NotAfter || len(sealed) != 96 {
		t.Fatal("the shared frame does not verify")
	}
}

func layersFrame(signer ed25519.PrivateKey, leaseID, notAfter uint64, sealed []byte) []byte {
	return envelopesig.SignLayersFrame(signer, testGenesis, leaseID, notAfter, sealed)
}

func putLayers(server http.Handler, leaseID uint64, frame, signature []byte) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPut, "/envelopes/"+itoa(leaseID)+"/image-layers", bytes.NewReader(frame))
	req.Header.Set(SignatureHeader, "0x"+hex.EncodeToString(signature))
	rec := httptest.NewRecorder()
	server.ServeHTTP(rec, req)
	return rec
}

func getLayers(server http.Handler, leaseID uint64) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodGet, "/envelopes/"+itoa(leaseID)+"/image-layers", nil)
	rec := httptest.NewRecorder()
	server.ServeHTTP(rec, req)
	return rec
}

func itoa(v uint64) string { return strconv.FormatUint(v, 10) }

func setLeaseState(v *fakeValidator, leaseID uint64, state byte) {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.states[leaseID] = state
}

func futureNotAfter(offset uint64) uint64 {
	return uint64(time.Now().Unix()) + offset
}

func sealedBytes() []byte { return bytes.Repeat([]byte{0x33}, 200) }

func TestLayersPartAcceptedFromTheConsumerAndServed(t *testing.T) {
	server, validator, _, _ := testServer(t)
	validator.withLease(5, LeaseStateActive, false)
	frame := layersFrame(testKey(), 5, futureNotAfter(3600), sealedBytes())
	rec := putLayers(server.Handler(), 5, frame, envelopesig.SignLayersPut(testKey(), testGenesis, 5, frame))
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body %q", rec.Code, rec.Body.String())
	}
	got := getLayers(server.Handler(), 5)
	if got.Code != http.StatusOK || !bytes.Equal(got.Body.Bytes(), frame) {
		t.Fatalf("GET = %d, frame served: %v", got.Code, bytes.Equal(got.Body.Bytes(), frame))
	}
}

func TestLayersPutWithASpecSignatureIsRefused(t *testing.T) {
	server, validator, _, _ := testServer(t)
	validator.withLease(5, LeaseStateActive, false)
	frame := layersFrame(testKey(), 5, futureNotAfter(3600), sealedBytes())
	// The spec kind's signature over the same bytes must not verify as a layers PUT.
	spec := consumerSignature(testKey(), testGenesis, 5, frame)
	if rec := putLayers(server.Handler(), 5, frame, spec); rec.Code != http.StatusForbidden {
		t.Fatalf("spec-kind PUT signature accepted for layers: %d", rec.Code)
	}
}

func TestLayersFrameSignedByAnotherKeyIsRefused(t *testing.T) {
	server, validator, _, _ := testServer(t)
	validator.withLease(5, LeaseStateActive, false)
	frame := layersFrame(otherKey(), 5, futureNotAfter(3600), sealedBytes())
	rec := putLayers(server.Handler(), 5, frame, envelopesig.SignLayersPut(testKey(), testGenesis, 5, frame))
	if rec.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want 403", rec.Code)
	}
}

func TestLayersPartReplacesOnlyWithALaterNotAfter(t *testing.T) {
	server, validator, _, _ := testServer(t)
	validator.withLease(5, LeaseStateActive, false)
	first := layersFrame(testKey(), 5, futureNotAfter(3600), sealedBytes())
	later := layersFrame(testKey(), 5, futureNotAfter(7200), sealedBytes())
	same := layersFrame(testKey(), 5, futureNotAfter(3600), bytes.Repeat([]byte{0x44}, 200))
	put := func(frame []byte) int {
		return putLayers(server.Handler(), 5, frame, envelopesig.SignLayersPut(testKey(), testGenesis, 5, frame)).Code
	}
	if put(first) != http.StatusOK {
		t.Fatal("the first part is refused")
	}
	if put(same) != http.StatusConflict {
		t.Fatal("an equal not_after replaces a held part")
	}
	if put(later) != http.StatusOK {
		t.Fatal("a later not_after does not replace the held part")
	}
	if got := getLayers(server.Handler(), 5); !bytes.Equal(got.Body.Bytes(), later) {
		t.Fatal("the later part is not the one served")
	}
}

func TestLayersPartWithAnExpiredNotAfterIsRefused(t *testing.T) {
	server, validator, _, _ := testServer(t)
	validator.withLease(5, LeaseStateActive, false)
	frame := layersFrame(testKey(), 5, uint64(time.Now().Unix())-10, sealedBytes())
	rec := putLayers(server.Handler(), 5, frame, envelopesig.SignLayersPut(testKey(), testGenesis, 5, frame))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400", rec.Code)
	}
}

func TestLayersPartSurvivesConfirmationAndEndsWithTheLease(t *testing.T) {
	server, validator, _, _ := testServer(t)
	validator.withLease(5, LeaseStateActive, true)
	frame := layersFrame(testKey(), 5, futureNotAfter(3600), sealedBytes())
	if rec := putLayers(server.Handler(), 5, frame, envelopesig.SignLayersPut(testKey(), testGenesis, 5, frame)); rec.Code != http.StatusOK {
		t.Fatalf("a confirmed lease refused a layer part: %d", rec.Code)
	}
	if rec := getLayers(server.Handler(), 5); rec.Code != http.StatusOK {
		t.Fatalf("a confirmed lease lost its layer part: %d", rec.Code)
	}
	setLeaseState(validator, 5, LeaseStateCompleted)
	if rec := getLayers(server.Handler(), 5); rec.Code != http.StatusGone {
		t.Fatalf("GET after the lease ended = %d, want 410", rec.Code)
	}
	if got := getLayers(server.Handler(), 5); got.Code != http.StatusNotFound {
		t.Fatalf("the part was not deleted with the lease: %d", got.Code)
	}
}

func TestSweepDropsPartsOfEndedLeasesAndExpiredParts(t *testing.T) {
	server, validator, _, _ := testServer(t)
	validator.withLease(5, LeaseStateActive, false)
	validator.withLease(6, LeaseStateActive, false)
	for _, leaseID := range []uint64{5, 6} {
		frame := layersFrame(testKey(), leaseID, futureNotAfter(3600), sealedBytes())
		if rec := putLayers(server.Handler(), leaseID, frame, envelopesig.SignLayersPut(testKey(), testGenesis, leaseID, frame)); rec.Code != http.StatusOK {
			t.Fatalf("PUT %d: %d", leaseID, rec.Code)
		}
	}
	setLeaseState(validator, 6, LeaseStateCompleted)
	if deleted := server.SweepOnce(t.Context()); deleted != 1 {
		t.Fatalf("sweep deleted %d parts, want 1", deleted)
	}
	if server.layers.Len() != 1 {
		t.Fatalf("held parts = %d, want 1", server.layers.Len())
	}
}

func TestSpecEnvelopeRouteIsUnchangedByTheLayersRoute(t *testing.T) {
	server, validator, store, _ := testServer(t)
	validator.withLease(5, LeaseStateActive, false)
	body := validEnvelope()
	if rec := put(server, 5, body); rec.Code != http.StatusOK {
		t.Fatalf("spec PUT: %d", rec.Code)
	}
	if _, ok := store.Get(5); !ok {
		t.Fatal("the spec envelope was not stored")
	}
	if server.layers.Len() != 0 {
		t.Fatal("a spec PUT stored a layer part")
	}
}
