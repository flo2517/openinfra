// Package tenantcall reads a tenant's finalized call out of a block's
// extrinsics for ADR-039 Amendment 3 (K9). It is pure: the caller decodes the
// block and passes the extrinsics in. A call whose wrapper is not known is an
// error, never skipped as if absent (KR3).
package tenantcall

import (
	"errors"
	"fmt"
)

// Account is a 32-byte account or key public key.
type Account [32]byte

// Wrapper names of the calls that may carry a tenant's call.
const (
	// WrapperNone: the extrinsic is the call itself.
	WrapperNone = ""
	// WrapperActAs: pallet-keys act_as. The signer is a key acting for an
	// identity; the chain refuses any signer but the identity's present key.
	WrapperActAs = "keys.act_as"
)

// ErrUnknownWrapper is returned for a wrapper this verifier does not know.
var ErrUnknownWrapper = errors.New("tenantcall: unknown wrapper refused")

// Extrinsic is one decoded extrinsic of a finalized block.
type Extrinsic struct {
	// Signer is the account or key that signed the extrinsic.
	Signer Account
	// Wrapper is WrapperNone or WrapperActAs; anything else is refused.
	Wrapper string
	// Identity is the account act_as acts for. Used only with WrapperActAs.
	Identity Account
	// Inner is the call inside act_as. Used only with WrapperActAs.
	Inner *Call
	// Outer is the call of a WrapperNone extrinsic.
	Outer *Call
	// Succeeded is the extrinsic's own outcome from its block events.
	Succeeded bool
}

// Call names a call of a pallet.
type Call struct {
	Name      string // e.g. "lease.request_completion"
	Succeeded bool   // the call's own outcome, from its events
}

// Acting is the account a call counts for, the call's name, and whether it
// succeeded. Presence in the body is not success: both the wrapper and the
// call must have succeeded.
type Acting struct {
	Account   Account
	Call      string
	Succeeded bool
}

// Of returns the acting account, call and outcome of one extrinsic. An
// unknown wrapper, or a missing call, is an error: the verifier must not
// read past it as if it were absent.
func Of(e Extrinsic) (Acting, error) {
	switch e.Wrapper {
	case WrapperNone:
		if e.Outer == nil {
			return Acting{}, errors.New("tenantcall: extrinsic has no call")
		}
		return Acting{
			Account:   e.Signer,
			Call:      e.Outer.Name,
			Succeeded: e.Succeeded && e.Outer.Succeeded,
		}, nil
	case WrapperActAs:
		if e.Inner == nil {
			return Acting{}, errors.New("tenantcall: act_as has no inner call")
		}
		// act_as fails whenever its inner call fails, so the wrapper's own
		// outcome already covers it; both are checked anyway.
		return Acting{
			Account:   e.Identity,
			Call:      e.Inner.Name,
			Succeeded: e.Succeeded && e.Inner.Succeeded,
		}, nil
	default:
		return Acting{}, fmt.Errorf("%w: %q", ErrUnknownWrapper, e.Wrapper)
	}
}

// Result is what one block says about a lease's completion.
type Result int

const (
	// NotFound: no call of the consumer completes the lease in this block.
	NotFound Result = iota
	// Found: a direct request_completion signed by the consumer. Success is
	// not checked for a direct call: the extrinsic is in a finalized block, so
	// the consumer's signature is valid, and the state already says the lease
	// is Completed with its terminal block.
	Found
	// WrappedOnly: only a wrapped call (act_as) matches. It is not verified,
	// never failed: anyone can place a failing wrapped call in a block.
	WrappedOnly
)

// FindCompletion reads one block. A direct call wins over a wrapped one. An
// unknown wrapper anywhere in the block is an error, and the scan stops there.
func FindCompletion(block []Extrinsic, consumer Account) (Result, error) {
	wrapped := false
	for _, e := range block {
		a, err := Of(e)
		if err != nil {
			return NotFound, err
		}
		if a.Call != "lease.request_completion" || a.Account != consumer {
			continue
		}
		if e.Wrapper == WrapperNone {
			return Found, nil
		}
		wrapped = true
	}
	if wrapped {
		return WrappedOnly, nil
	}
	return NotFound, nil
}

// SignerResult is what an entry's signer means for the provider of its lease
// (ADR-039 Amendment 3, rule 5 and C9).
type SignerResult int

const (
	// SignerMatches: the signer is the provider of the lease.
	SignerMatches SignerResult = iota
	// SignerNotVerified: it does not match, and the provider has key history.
	// The key valid at the anchor block is not yet read, so this is never
	// a failure.
	SignerNotVerified
	// SignerFails: it does not match, and the provider has no key history.
	SignerFails
)

// CheckSigner reports the signer result. A provider that has changed its key
// is never shown as failed.
func CheckSigner(signer, provider Account, hasKeyHistory bool) SignerResult {
	if signer == provider {
		return SignerMatches
	}
	if hasKeyHistory {
		return SignerNotVerified
	}
	return SignerFails
}
