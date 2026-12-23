package tenantcall

// TenantRequestedHolds is the TENANT_REQUESTED reason (ADR-039 Amendment 3,
// B4): the lease is Completed, its terminal block N is at or before the
// anchor, and block N holds the consumer's direct request_completion for this
// lease. The caller passes the result FindCompletion gave for block N; only
// Found counts. The terminal block is read from TerminalLeaseBlocks.
func TenantRequestedHolds(l Lease, terminalBlock, anchorBlock uint32, inTerminalBlock Result) bool {
	return l.State == LeaseCompleted && terminalBlock <= anchorBlock && inTerminalBlock == Found
}

// Answer is the three answers for TENANT_REQUESTED (security wiring note).
// AnswerNotVerified is the zero value, so an error or an unread answer can never
// read as holds.
type Answer int

const (
	// AnswerNotVerified: anything the reader cannot settle: the lease is not
	// Completed yet, the terminal block is after the anchor, the block holds an
	// unknown wrapper or an unknown call, or the chain could not be read.
	AnswerNotVerified Answer = iota
	// AnswerHolds: the lease is Completed, its terminal block is at or before
	// the anchor, and that block holds the consumer's direct completion.
	AnswerHolds
	// AnswerFailed: the lease is Completed at or before the anchor, the terminal
	// block is readable, and it holds no completion by the consumer. The
	// completion came from someone else, so TENANT_REQUESTED does not hold.
	AnswerFailed
)

// TenantRequestedAnswer gives the answer for one lease at one anchor. The
// caller passes the Result FindCompletion gave for the terminal block.
func TenantRequestedAnswer(l Lease, terminalBlock, anchorBlock uint32, inTerminalBlock Result) Answer {
	if l.State != LeaseCompleted || terminalBlock > anchorBlock {
		return AnswerNotVerified
	}
	switch inTerminalBlock {
	case Found:
		return AnswerHolds
	case NotFound:
		return AnswerFailed
	default:
		return AnswerNotVerified
	}
}
