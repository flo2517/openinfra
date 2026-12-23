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

// FindCompletion looks in one block for a finalized request_completion by
// the given consumer for the given lease. It returns found=false only when
// every extrinsic was read and none matches. An unknown wrapper stops the
// scan with an error.
func FindCompletion(block []Extrinsic, consumer Account) (found bool, err error) {
	for _, e := range block {
		a, err := Of(e)
		if err != nil {
			return false, err
		}
		if a.Call == "lease.request_completion" && a.Account == consumer && a.Succeeded {
			return true, nil
		}
	}
	return false, nil
}
