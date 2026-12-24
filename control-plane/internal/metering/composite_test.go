package metering

// ADR-050 stage 1: composite Ed25519 + ML-DSA-65 metering evidence,
// dual-accept (legacy Ed25519-only evidence is covered by service_test.go).

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"testing"

	"github.com/openinfra/network/internal/compositesig"
	agentv1 "github.com/openinfra/network/protocol/generated/go/agent/v1"
	sharedv1 "github.com/openinfra/network/protocol/generated/go/shared/v1"
	"google.golang.org/protobuf/proto"
)

// upgradeFixture gives the fixture's provider a composite identity built on
// its Ed25519 key (same Ed25519 half), registers the composite public key, and
// returns the composite signing key.
func upgradeFixture(t *testing.T, f *testFixture) *compositesig.PrivateKey {
	t.Helper()
	seed := make([]byte, compositesig.SeedSize)
	if _, err := rand.Read(seed); err != nil {
		t.Fatal(err)
	}
	f.privateKey = ed25519.NewKeyFromSeed(seed[:ed25519.SeedSize])
	f.repository.publicKeys[f.providerID] = f.privateKey.Public().(ed25519.PublicKey)
	key, err := compositesig.NewPrivateKey(compositesig.Composite65, seed)
	if err != nil {
		t.Fatal(err)
	}
	f.repository.compositeKeys[f.providerID] = key.PublicKey()
	return key
}

func withComposite(t *testing.T, response *agentv1.GetUsageSummaryResponse, key *compositesig.PrivateKey) {
	t.Helper()
	sig, err := key.Sign(CompositeContext, signedBytes([32]byte{}, response.Summary))
	if err != nil {
		t.Fatal(err)
	}
	response.CompositeSignature = sig
}

func record(t *testing.T, f *testFixture, response *agentv1.GetUsageSummaryResponse) Result {
	t.Helper()
	result, err := f.service.RecordUsage(context.Background(), f.providerID, response)
	if err != nil {
		t.Fatalf("RecordUsage: %v", err)
	}
	return result
}

func TestCompositeEvidenceIsAcceptedAndStoredForAudit(t *testing.T) {
	f := newTestFixture(t)
	key := upgradeFixture(t, f)
	response := f.signedResponse(1, uint64(f.now.Unix()))
	withComposite(t, response, key)

	result := record(t, f, response)
	if result.Outcome != OutcomeAccepted {
		t.Fatalf("outcome = %s, want accepted", result.Outcome)
	}
	if string(f.repository.compositeSignatures[result.EvidenceID]) != string(response.CompositeSignature) {
		t.Fatal("the verified composite signature was not stored with the evidence")
	}
}

func TestCompositeEvidenceRefusedWhenAnyHalfIsWrong(t *testing.T) {
	for name, mutate := range map[string]func(*testing.T, *agentv1.GetUsageSummaryResponse, *compositesig.PrivateKey){
		"corrupt ML-DSA half": func(_ *testing.T, r *agentv1.GetUsageSummaryResponse, _ *compositesig.PrivateKey) {
			r.CompositeSignature[ed25519.SignatureSize+9] ^= 1
		},
		"corrupt Ed25519 half of the composite": func(_ *testing.T, r *agentv1.GetUsageSummaryResponse, _ *compositesig.PrivateKey) {
			r.CompositeSignature[0] ^= 1
		},
		"signed under another surface context": func(t *testing.T, r *agentv1.GetUsageSummaryResponse, k *compositesig.PrivateKey) {
			sig, err := k.Sign("openinfra/join/v1", signedBytes([32]byte{}, r.Summary))
			if err != nil {
				t.Fatal(err)
			}
			r.CompositeSignature = sig
		},
		"composite signature of a different summary": func(t *testing.T, r *agentv1.GetUsageSummaryResponse, k *compositesig.PrivateKey) {
			replay := proto.Clone(r.Summary).(*sharedv1.MeteringSummary)
			replay.Sequence = 99
			sig, err := k.Sign(CompositeContext, signedBytes([32]byte{}, replay))
			if err != nil {
				t.Fatal(err)
			}
			r.CompositeSignature = sig
		},
		"truncated to the Ed25519 half": func(_ *testing.T, r *agentv1.GetUsageSummaryResponse, _ *compositesig.PrivateKey) {
			r.CompositeSignature = r.CompositeSignature[:ed25519.SignatureSize]
		},
	} {
		t.Run(name, func(t *testing.T) {
			f := newTestFixture(t)
			key := upgradeFixture(t, f)
			response := f.signedResponse(1, uint64(f.now.Unix()))
			withComposite(t, response, key)
			mutate(t, response, key)

			result := record(t, f, response)
			if result.Outcome != OutcomeInvalidSignature {
				t.Fatalf("outcome = %s, want invalid_signature", result.Outcome)
			}
			if rejection, ok := f.repository.lastRejection(); !ok || rejection.Reason != "invalid_signature" {
				t.Fatal("a bad composite signature must be recorded as a rejection")
			}
		})
	}
}

// The Ed25519 signature stays required: pallet-escrow verifies it on-chain.
func TestCompositeEvidenceStillNeedsTheEd25519Signature(t *testing.T) {
	f := newTestFixture(t)
	key := upgradeFixture(t, f)
	response := f.signedResponse(1, uint64(f.now.Unix()))
	withComposite(t, response, key)
	response.Signature[0] ^= 0xFF
	if got := record(t, f, response).Outcome; got != OutcomeInvalidSignature {
		t.Fatalf("outcome = %s, want invalid_signature", got)
	}
}

// Dual-accept: an Agent that has not upgraded keeps being accepted, even when
// its provider already registered a composite key (an Agent rollback).
func TestLegacyEvidenceStillAcceptedForAnUpgradedProvider(t *testing.T) {
	f := newTestFixture(t)
	upgradeFixture(t, f)
	result := record(t, f, f.signedResponse(1, uint64(f.now.Unix())))
	if result.Outcome != OutcomeAccepted {
		t.Fatalf("outcome = %s, want accepted", result.Outcome)
	}
	if len(f.repository.compositeSignatures[result.EvidenceID]) != 0 {
		t.Fatal("no composite signature was sent, none may be stored")
	}
}

// An upgraded Agent whose provider has not re-joined yet (no registered
// composite key) cannot be checked: the evidence is accepted on the Ed25519
// signature alone and the unverified composite signature is not stored.
func TestCompositeSignatureWithoutRegisteredKeyIsIgnoredNotStored(t *testing.T) {
	f := newTestFixture(t)
	key := upgradeFixture(t, f)
	delete(f.repository.compositeKeys, f.providerID)
	response := f.signedResponse(1, uint64(f.now.Unix()))
	withComposite(t, response, key)

	result := record(t, f, response)
	if result.Outcome != OutcomeAccepted {
		t.Fatalf("outcome = %s, want accepted", result.Outcome)
	}
	if len(f.repository.compositeSignatures[result.EvidenceID]) != 0 {
		t.Fatal("an unverifiable composite signature must not be stored")
	}
}

func TestMeteringCompositeContextLiteral(t *testing.T) {
	if CompositeContext != "openinfra/metering/v1" {
		t.Fatalf("CompositeContext = %q; the Agent and the vectors use openinfra/metering/v1", CompositeContext)
	}
}
