package secretupdate

import "errors"

// ADR-051 §4 acceptance rules that do not need the envelope opened. The Agent
// runs them in this order before it opens the envelope with its provider key:
//
//  1. the deadline: not_after_block must not be below the finalized head;
//  2. the signature: the composite TSI signature must verify under the TSI
//     public key from the Agent's own verified spec;
//  3. the version: version must be strictly greater than the last applied
//     version for this (lease, secret), read from persisted state.
//
// Any refusal leaves the last applied value in place (fail-to-previous). The
// returned error names the step, and carries no secret value or name.

var (
	ErrExpired         = errors.New("secretupdate: update is past its not_after_block")
	ErrReplayedVersion = errors.New("secretupdate: version is not greater than the last applied version")
	ErrMissingTSIKey   = errors.New("secretupdate: no TSI public key to verify against")
)

// Update is the set of fields the acceptance checks read.
type Update struct {
	LeaseID       uint64
	SecretID      [32]byte
	Version       uint64
	NotAfterBlock uint64
	Envelope      []byte
	Signature     []byte
}

// Accept runs steps 1-3. finalizedHead is the finalized block number the
// Agent read from the chain itself, never from the mailbox. lastApplied is the
// version persisted for this (lease, secret); 0 means none applied yet, so any
// version >= 1 is accepted.
func Accept(genesis [32]byte, tsiPublicKey []byte, finalizedHead, lastApplied uint64, u Update) error {
	if len(tsiPublicKey) == 0 {
		return ErrMissingTSIKey
	}
	if u.NotAfterBlock < finalizedHead {
		return ErrExpired
	}
	if err := Verify(tsiPublicKey, genesis, u.LeaseID, u.SecretID, u.Version, u.NotAfterBlock, u.Envelope, u.Signature); err != nil {
		return err
	}
	if u.Version <= lastApplied {
		return ErrReplayedVersion
	}
	return nil
}
