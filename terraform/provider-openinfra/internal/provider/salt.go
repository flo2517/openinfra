package provider

import "errors"

// saltSource supplies the 32-byte spec salt for one workload. The choice of
// implementation is ADR-062 Q4 (derive from the key, or keep a random salt
// out of state). Until that is decided, the only implementation refuses, so
// no spec is sealed with a salt the tenant cannot reproduce.
type saltSource interface {
	Salt(seed []byte, workloadID string) ([]byte, error)
}

var errSaltDecisionPending = errors.New("openinfra_workload create: the spec salt is not decided yet (ADR-062 Q4); no workload is submitted until it is")

// pendingSalt is the current saltSource.
type pendingSalt struct{}

func (pendingSalt) Salt([]byte, string) ([]byte, error) {
	return nil, errSaltDecisionPending
}

// currentSalt is the salt source Create uses. Changing it is the only edit
// the Q4 decision needs in the apply path.
var currentSalt saltSource = pendingSalt{}
