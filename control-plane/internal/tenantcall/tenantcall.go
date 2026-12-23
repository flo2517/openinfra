// Package tenantcall reads a lease's completion out of one finalized block for
// ADR-039 Amendment 3 (K9). It is pure: the caller decodes the block and passes
// the extrinsics in. The same rules, and the same shared case file
// (docs/adr/vectors/tenant-call-cases.txt), are in the Agent's Rust twin.
package tenantcall

// Account is a 32-byte account or key public key.
type Account [32]byte

// WrapperNone marks an extrinsic that is the call itself.
const WrapperNone = ""

// WrapperActAs is pallet-keys act_as: a key acting for an identity.
const WrapperActAs = "keys.act_as"

// CompletionCall is the call that completes a lease.
const CompletionCall = "lease.request_completion"

// Call names a call and the lease it is for.
type Call struct {
	Name  string
	Lease uint64
}

// Extrinsic is one decoded extrinsic of a finalized block. Its outcome is not
// used: a direct call counts by its presence in a finalized block (C8).
type Extrinsic struct {
	Signer   Account
	Wrapper  string
	Identity Account // act_as: the account acted for
	Inner    *Call   // act_as: the call inside
	Outer    *Call   // WrapperNone: the call itself
}

// Result is what one block says about a lease's completion.
type Result int

const (
	// NotFound: nothing in the block concerns this lease's completion.
	NotFound Result = iota
	// Found: the consumer's direct request_completion for this lease.
	Found
	// NotVerified: a wrapped call for this lease, or a wrapper this verifier
	// does not know. Never a failure: anyone can place such an extrinsic.
	NotVerified
)

// FindCompletion reads one block for the consumer's completion of one lease.
// The result does not depend on the order of the extrinsics (D2):
//  1. a direct call by the consumer for this lease wins;
//  2. otherwise, a wrapped call for this lease by the consumer, or any unknown
//     wrapper in the block, gives NotVerified;
//  3. otherwise NotFound.
//
// A call for another lease never counts (D1).
func FindCompletion(block []Extrinsic, consumer Account, lease uint64) Result {
	direct, notVerified := false, false
	for _, e := range block {
		switch e.Wrapper {
		case WrapperNone:
			if e.Outer != nil && e.Outer.Name == CompletionCall && e.Outer.Lease == lease && e.Signer == consumer {
				direct = true
			}
		case WrapperActAs:
			if e.Inner != nil && e.Inner.Name == CompletionCall && e.Inner.Lease == lease && e.Identity == consumer {
				notVerified = true
			}
		default:
			notVerified = true
		}
	}
	switch {
	case direct:
		return Found
	case notVerified:
		return NotVerified
	default:
		return NotFound
	}
}

// SignerResult is what an entry's signer means for the lease's provider
// (ADR-039 Amendment 3, rule 5 and C9). "Provider" is the registered public key
// of the lease's provider, compared with the entry's signer, both 32 bytes.
type SignerResult int

const (
	// SignerMatches: the signer is the provider's registered key.
	SignerMatches SignerResult = iota
	// SignerNotVerified: it differs, and the provider has key history. The key
	// valid at the anchor block is not read yet, so this is never a failure.
	SignerNotVerified
	// SignerFails: it differs, and the provider has no key history.
	SignerFails
)

// CheckSigner reports the signer result. A provider that has changed its key is
// never shown as failed.
func CheckSigner(signer, provider Account, hasKeyHistory bool) SignerResult {
	if signer == provider {
		return SignerMatches
	}
	if hasKeyHistory {
		return SignerNotVerified
	}
	return SignerFails
}
