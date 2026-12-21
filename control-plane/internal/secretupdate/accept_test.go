package secretupdate

import (
	"bytes"
	"errors"
	"testing"

	"github.com/openinfra/network/internal/compositesig"
)

func acceptFixture(t *testing.T) (*compositesig.PrivateKey, Update) {
	t.Helper()
	k := testKey(t)
	sid := SecretID("db-password")
	u := Update{LeaseID: vecLease, SecretID: sid, Version: 3, NotAfterBlock: 1000, Envelope: vecEnvelope}
	sig, err := Sign(k, vecGenesisArr(), u.LeaseID, u.SecretID, u.Version, u.NotAfterBlock, u.Envelope)
	if err != nil {
		t.Fatal(err)
	}
	u.Signature = sig
	return k, u
}

func TestAcceptValidUpdate(t *testing.T) {
	k, u := acceptFixture(t)
	if err := Accept(vecGenesisArr(), k.PublicKey(), 900, 2, u); err != nil {
		t.Fatalf("valid update refused: %v", err)
	}
}

// The deadline is checked first: an expired update is refused as expired even
// when its signature is also wrong, so the Agent never spends a verify on it.
func TestAcceptRefusesExpiredBeforeAnythingElse(t *testing.T) {
	k, u := acceptFixture(t)
	u.NotAfterBlock = 899
	u.Signature = []byte("garbage")
	if err := Accept(vecGenesisArr(), k.PublicKey(), 900, 0, u); !errors.Is(err, ErrExpired) {
		t.Fatalf("err = %v, want ErrExpired", err)
	}
}

func TestAcceptDeadlineIsInclusive(t *testing.T) {
	k, u := acceptFixture(t)
	u.NotAfterBlock = 900
	sig, err := Sign(k, vecGenesisArr(), u.LeaseID, u.SecretID, u.Version, u.NotAfterBlock, u.Envelope)
	if err != nil {
		t.Fatal(err)
	}
	u.Signature = sig
	if err := Accept(vecGenesisArr(), k.PublicKey(), 900, 2, u); err != nil {
		t.Fatalf("update at the head refused: %v", err)
	}
}

func TestAcceptRefusesBadSignature(t *testing.T) {
	k, u := acceptFixture(t)
	u.Envelope = []byte("tampered")
	if err := Accept(vecGenesisArr(), k.PublicKey(), 900, 2, u); !errors.Is(err, ErrSignatureInvalid) {
		t.Fatalf("err = %v, want ErrSignatureInvalid", err)
	}
}

// Replay and rollback: a repeated or lower version is refused, including when
// the persisted last-applied value is the only thing that differs.
func TestAcceptRefusesReplayedAndLowerVersion(t *testing.T) {
	k, u := acceptFixture(t)
	for _, last := range []uint64{3, 4} {
		if err := Accept(vecGenesisArr(), k.PublicKey(), 900, last, u); !errors.Is(err, ErrReplayedVersion) {
			t.Errorf("last=%d: err = %v, want ErrReplayedVersion", last, err)
		}
	}
}

func TestAcceptFirstVersionAgainstNothingApplied(t *testing.T) {
	k, u := acceptFixture(t)
	u.Version = 1
	sig, err := Sign(k, vecGenesisArr(), u.LeaseID, u.SecretID, u.Version, u.NotAfterBlock, u.Envelope)
	if err != nil {
		t.Fatal(err)
	}
	u.Signature = sig
	if err := Accept(vecGenesisArr(), k.PublicKey(), 900, 0, u); err != nil {
		t.Fatalf("first version refused: %v", err)
	}
}

func TestAcceptRefusesWithoutTSIKey(t *testing.T) {
	_, u := acceptFixture(t)
	if err := Accept(vecGenesisArr(), nil, 900, 2, u); !errors.Is(err, ErrMissingTSIKey) {
		t.Fatalf("err = %v, want ErrMissingTSIKey", err)
	}
}

// A refusal names its step and carries no value or name.
func TestRefusalErrorsCarryNoSecretMaterial(t *testing.T) {
	k, u := acceptFixture(t)
	u.Version = 1
	err := Accept(vecGenesisArr(), k.PublicKey(), 900, 2, u)
	if err == nil || bytes.Contains([]byte(err.Error()), vecEnvelope) {
		t.Fatalf("refusal = %v; must be non-nil and free of envelope bytes", err)
	}
}
