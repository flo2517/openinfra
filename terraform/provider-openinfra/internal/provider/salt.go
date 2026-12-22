package provider

import "github.com/openinfra/network/pkg/tenantclient"

// saltSource supplies the 32-byte spec salt for one workload. The decision
// (ADR-062 Q4, accepted: derive from the key) makes the salt a function of the
// tenant key and the workload id, so state never holds it and a retry
// reproduces the spec bytes.
type saltSource interface {
	Salt(seed []byte, genesis [32]byte, workloadID string) ([]byte, error)
}

// derivedSalt is the accepted salt source.
type derivedSalt struct{}

func (derivedSalt) Salt(seed []byte, genesis [32]byte, workloadID string) ([]byte, error) {
	return tenantclient.DeriveSpecSalt(seed, genesis, workloadID)
}

// currentSalt is the salt source Create uses.
var currentSalt saltSource = derivedSalt{}
