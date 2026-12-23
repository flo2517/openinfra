package tenantobjects

// What the writer does with a refused PutGrantedBlob (storage's answer, 19:48 UTC: no error detail,
// the status code alone). UNAVAILABLE is a busy node, a chain or journal that cannot be read, or a
// name being written at that moment: retry soon with backoff. RESOURCE_EXHAUSTED is a limit or a
// quota and never "busy": the day limit clears at the next window, but the total limit, the name
// bound and a quota that only a delete frees do not. The status alone cannot say which, so the
// writer holds, retries once at the next window, and reports a second refusal as final.
// ALREADY_EXISTS with other bytes and PERMISSION_DENIED are final.

import "google.golang.org/grpc/codes"

// PutAction is what the writer does after a refused put.
type PutAction int

const (
	// PutRetrySoon: busy or unreadable; retry with backoff.
	PutRetrySoon PutAction = iota
	// PutHoldUntilNextWindow: a limit or quota; try again at the next day window, once.
	PutHoldUntilNextWindow
	// PutFinal: stop this name and report it. Never silently drop.
	PutFinal
)

// PutAfterRefusal maps a PutGrantedBlob status code to the writer's action. alreadyTried is
// true when this name was already held for a window and refused again.
func PutAfterRefusal(code codes.Code, alreadyTried bool) PutAction {
	switch code {
	case codes.Unavailable:
		return PutRetrySoon
	case codes.ResourceExhausted:
		if alreadyTried {
			return PutFinal
		}
		return PutHoldUntilNextWindow
	default:
		return PutFinal
	}
}

// ListAfterRefusal maps a ListNamedBlobs status: "too many listings" is RESOURCE_EXHAUSTED and
// clears after a minute, so the caller waits and does not give up.
func ListAfterRefusal(code codes.Code) PutAction {
	if code == codes.ResourceExhausted {
		return PutRetrySoon
	}
	return PutAfterRefusal(code, true)
}
