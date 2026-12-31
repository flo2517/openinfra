package tenantclient

import (
	"errors"
	"testing"

	agentv1 "github.com/openinfra/network/protocol/generated/go/agent/v1"
)

// A spec with no secrets is bounded by the same mailbox envelope as one with secrets: it is refused before it is
// signed and paid for, not after.
func TestBuildSpecBytesRefusesAPlainSpecOverTheEnvelope(t *testing.T) {
	inputs := secretInputs()
	inputs.Secrets = nil
	// One signature of about 300 KiB: the spec alone is larger than the envelope bound.
	inputs.ImageSignatures = []*agentv1.ImageSignature{{
		PublisherPublicKey: make([]byte, 32),
		Signature:          make([]byte, 300*1024),
	}}
	if _, err := BuildSpecBytes(inputs, make([]byte, SaltLen)); !errors.Is(err, ErrSpecTooLarge) {
		t.Fatalf("a plain spec over the envelope bound: err = %v, want ErrSpecTooLarge", err)
	}
	// A plain spec well inside the bound is still built.
	small := secretInputs()
	small.Secrets = nil
	if _, err := BuildSpecBytes(small, make([]byte, SaltLen)); err != nil {
		t.Fatalf("a small plain spec must build: %v", err)
	}
}
