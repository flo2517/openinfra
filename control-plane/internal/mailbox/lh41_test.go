package mailbox

import (
	"net/http"
	"testing"

	"github.com/openinfra/network/internal/envelopesig"
)

// LH41: a lease that never started stays Created on chain, with its end block behind the finalized
// head. Its held data must go once the head reaches that end, and nothing new may be stored for it.

func TestAnUnstartedLeaseEndsAtItsEndBlockForDeclarations(t *testing.T) {
	handler, validator, server := ingressServer(t)
	validator.withLease(5, LeaseStateCreated, false)
	validator.setEnd(5, 100)
	validator.setHead(99)
	frame, put := signedIngress(testKey(), 5, 0, 1, futureNotAfter(3600), sealedBytes())
	if rec := putIngressFrame(handler, 5, 0, frame, put); rec.Code != http.StatusOK {
		t.Fatalf("PUT before the end block = %d", rec.Code)
	}
	server.SweepOnce(t.Context())
	if server.ingress.Len() != 1 {
		t.Fatal("the declaration was dropped before the lease's end block")
	}
	validator.setHead(100)
	server.SweepOnce(t.Context())
	if server.ingress.Len() != 0 {
		t.Fatal("the declarations of a lease past its end block were kept")
	}
	next, nextPut := signedIngress(testKey(), 5, 0, 2, futureNotAfter(3600), sealedBytes())
	if rec := putIngressFrame(handler, 5, 0, next, nextPut); rec.Code != http.StatusConflict {
		t.Fatalf("PUT past the end block = %d, want 409", rec.Code)
	}
}

func TestAnUnstartedLeaseEndsAtItsEndBlockForImageLayers(t *testing.T) {
	server, validator, _, _ := testServer(t)
	validator.withLease(5, LeaseStateCreated, false)
	validator.setEnd(5, 100)
	validator.setHead(99)
	frame := layersFrame(testKey(), 5, futureNotAfter(3600), sealedBytes())
	if rec := putLayers(server.Handler(), 5, frame, envelopesig.SignLayersPut(testKey(), testGenesis, 5, frame)); rec.Code != http.StatusOK {
		t.Fatalf("PUT before the end block = %d", rec.Code)
	}
	validator.setHead(100)
	server.SweepOnce(t.Context())
	if server.layers.Len() != 0 {
		t.Fatal("the image-layers part of a lease past its end block was kept")
	}
	next := layersFrame(testKey(), 5, futureNotAfter(7200), sealedBytes())
	if rec := putLayers(server.Handler(), 5, next, envelopesig.SignLayersPut(testKey(), testGenesis, 5, next)); rec.Code != http.StatusConflict {
		t.Fatalf("image-layers PUT past the end block = %d, want 409", rec.Code)
	}
}

func TestAnUnstartedLeaseEndsAtItsEndBlockForLogGrants(t *testing.T) {
	server, validator, _, _ := testServer(t)
	validator.withLease(5, LeaseStateCreated, false)
	validator.setEnd(5, 100)
	validator.setHead(99)
	frame := logGrantFrame(testKey(), 5, futureNotAfter(3600), sealedBytes())
	if rec := logGrantPut(server.Handler(), 5, frame, envelopesig.LogGrant.SignPut(testKey(), testGenesis, 5, frame)); rec.Code != http.StatusOK {
		t.Fatalf("log grant PUT before the end block = %d", rec.Code)
	}
	validator.setHead(100)
	server.SweepOnce(t.Context())
	if server.logGrants.Len() != 0 {
		t.Fatal("the log-grant part of a lease past its end block was kept")
	}
	next := logGrantFrame(testKey(), 5, futureNotAfter(7200), sealedBytes())
	if rec := logGrantPut(server.Handler(), 5, next, envelopesig.LogGrant.SignPut(testKey(), testGenesis, 5, next)); rec.Code != http.StatusConflict {
		t.Fatalf("log grant PUT past the end block = %d, want 409", rec.Code)
	}
}
