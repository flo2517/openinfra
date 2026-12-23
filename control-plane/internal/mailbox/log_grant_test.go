package mailbox

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"

	"github.com/openinfra/network/internal/envelopesig"
)

// logGrantVectorPath is the shared vector the Rust Agent reads (ADR-068 Amendment 2, PR 2).
const logGrantVectorPath = "../../../provider-agent/crates/agent-chain/testdata/log-grant-frame.json"

// logGrantVector pins one log-grant frame and its PUT signature: fixed key, genesis and bytes.
type logGrantVector struct {
	Kind      string `json:"kind"`
	Genesis   string `json:"genesis"`
	LeaseID   uint64 `json:"lease_id"`
	Consumer  string `json:"consumer"`
	NotAfter  uint64 `json:"not_after"`
	Sealed    string `json:"sealed"`
	Scheme    uint8  `json:"scheme"`
	Message   string `json:"message"`
	Signature string `json:"signature"`
	Frame     string `json:"frame"`
	PutSig    string `json:"put_signature"`
}

func buildLogGrantVector() logGrantVector {
	sealed := bytes.Repeat([]byte{0x6b}, 96)
	const notAfter = uint64(1_900_000_000)
	const leaseID = uint64(7)
	frame := envelopesig.LogGrant.SignFrame(testKey(), testGenesis, leaseID, notAfter, sealed)
	scheme, signature, _, _, _ := envelopesig.SplitLayersFrame(frame)
	message := envelopesig.LogGrant.FrameMessage(testGenesis, leaseID, notAfter, sealed)
	put := envelopesig.LogGrant.SignPut(testKey(), testGenesis, leaseID, frame)
	consumer := testConsumerAccount()
	return logGrantVector{
		Kind:      "log-grant",
		Genesis:   hex.EncodeToString(testGenesis[:]),
		LeaseID:   leaseID,
		Consumer:  hex.EncodeToString(consumer[:]),
		NotAfter:  notAfter,
		Sealed:    hex.EncodeToString(sealed),
		Scheme:    uint8(scheme),
		Message:   hex.EncodeToString(message),
		Signature: hex.EncodeToString(signature),
		Frame:     hex.EncodeToString(frame),
		PutSig:    hex.EncodeToString(put),
	}
}

// TestWriteLogGrantFrameVector rewrites the shared vector. Run with OPENINFRA_REGENERATE_LOG_GRANT_FRAME=1.
func TestWriteLogGrantFrameVector(t *testing.T) {
	if os.Getenv("OPENINFRA_REGENERATE_LOG_GRANT_FRAME") != "1" {
		t.Skip("set OPENINFRA_REGENERATE_LOG_GRANT_FRAME=1 to rewrite the shared vector")
	}
	out, err := json.MarshalIndent(buildLogGrantVector(), "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(logGrantVectorPath, append(out, '\n'), 0o644); err != nil {
		t.Fatal(err)
	}
}

// TestLogGrantFrameVectorIsCommitted pins the committed vector to the Go formula and checks the
// frame and PUT signatures with the mailbox's verifiers.
func TestLogGrantFrameVectorIsCommitted(t *testing.T) {
	raw, err := os.ReadFile(logGrantVectorPath)
	if err != nil {
		t.Fatalf("read the shared vector: %v", err)
	}
	var committed logGrantVector
	if err := json.Unmarshal(raw, &committed); err != nil {
		t.Fatalf("parse the shared vector: %v", err)
	}
	if committed != buildLogGrantVector() {
		t.Fatal("the shared vector is stale: run with OPENINFRA_REGENERATE_LOG_GRANT_FRAME=1")
	}
	frame, _ := hex.DecodeString(committed.Frame)
	put, _ := hex.DecodeString(committed.PutSig)
	consumer := testConsumerAccount()
	notAfter, sealed, ok := envelopesig.LogGrant.VerifyFrame(testGenesis, committed.LeaseID, frame, consumer)
	if !ok || notAfter != committed.NotAfter || len(sealed) != 96 {
		t.Fatal("the shared frame does not verify as a log grant")
	}
	if !envelopesig.LogGrant.VerifyPut(testGenesis, committed.LeaseID, frame, consumer, put) {
		t.Fatal("the shared PUT signature does not verify as a log grant")
	}
}

func logGrantPut(server http.Handler, leaseID uint64, frame, signature []byte) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPut, "/envelopes/"+itoa(leaseID)+LogGrantPathSuffix, bytes.NewReader(frame))
	req.Header.Set(SignatureHeader, "0x"+hex.EncodeToString(signature))
	rec := httptest.NewRecorder()
	server.ServeHTTP(rec, req)
	return rec
}

func logGrantGet(server http.Handler, leaseID uint64) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodGet, "/envelopes/"+itoa(leaseID)+LogGrantPathSuffix, nil)
	rec := httptest.NewRecorder()
	server.ServeHTTP(rec, req)
	return rec
}

func logGrantFrame(signer ed25519.PrivateKey, leaseID, notAfter uint64, sealed []byte) []byte {
	return envelopesig.LogGrant.SignFrame(signer, testGenesis, leaseID, notAfter, sealed)
}

func TestLogGrantPartIsAcceptedAndServedOnItsOwnRoute(t *testing.T) {
	server, validator, _, _ := testServer(t)
	validator.withLease(5, LeaseStateActive, false)
	frame := logGrantFrame(testKey(), 5, futureNotAfter(3600), sealedBytes())
	rec := logGrantPut(server.Handler(), 5, frame, envelopesig.LogGrant.SignPut(testKey(), testGenesis, 5, frame))
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body %q", rec.Code, rec.Body.String())
	}
	got := logGrantGet(server.Handler(), 5)
	if got.Code != http.StatusOK || !bytes.Equal(got.Body.Bytes(), frame) {
		t.Fatalf("GET = %d, frame served: %v", got.Code, bytes.Equal(got.Body.Bytes(), frame))
	}
}

// A signature of one kind never verifies as the other, on either route.
func TestImageLayersAndLogGrantSignaturesDoNotCrossKinds(t *testing.T) {
	server, validator, _, _ := testServer(t)
	validator.withLease(5, LeaseStateActive, false)

	layersFrameBytes := layersFrame(testKey(), 5, futureNotAfter(3600), sealedBytes())
	layersSig := envelopesig.SignLayersPut(testKey(), testGenesis, 5, layersFrameBytes)
	if rec := logGrantPut(server.Handler(), 5, layersFrameBytes, layersSig); rec.Code != http.StatusForbidden {
		t.Fatalf("an image-layers PUT signature was accepted on the log-grant route: %d", rec.Code)
	}

	grantBytes := logGrantFrame(testKey(), 5, futureNotAfter(3600), sealedBytes())
	grantSig := envelopesig.LogGrant.SignPut(testKey(), testGenesis, 5, grantBytes)
	if rec := putLayers(server.Handler(), 5, grantBytes, grantSig); rec.Code != http.StatusForbidden {
		t.Fatalf("a log-grant PUT signature was accepted on the image-layers route: %d", rec.Code)
	}
}

// One lease can hold an image-layers part and a log grant at once: separate stores, separate bounds.
func TestLogGrantAndImageLayersHoldSeparatePartsForOneLease(t *testing.T) {
	server, validator, _, _ := testServer(t)
	validator.withLease(5, LeaseStateActive, false)
	layers := layersFrame(testKey(), 5, futureNotAfter(3600), sealedBytes())
	grant := logGrantFrame(testKey(), 5, futureNotAfter(7200), bytes.Repeat([]byte{0x77}, 96))
	if rec := putLayers(server.Handler(), 5, layers, envelopesig.SignLayersPut(testKey(), testGenesis, 5, layers)); rec.Code != http.StatusOK {
		t.Fatalf("image layers refused: %d", rec.Code)
	}
	if rec := logGrantPut(server.Handler(), 5, grant, envelopesig.LogGrant.SignPut(testKey(), testGenesis, 5, grant)); rec.Code != http.StatusOK {
		t.Fatalf("log grant refused next to an image-layers part: %d", rec.Code)
	}
	if got := getLayers(server.Handler(), 5); !bytes.Equal(got.Body.Bytes(), layers) {
		t.Fatal("the image-layers part is not served after a log grant")
	}
	if got := logGrantGet(server.Handler(), 5); !bytes.Equal(got.Body.Bytes(), grant) {
		t.Fatal("the log grant is not served after an image-layers part")
	}
}
