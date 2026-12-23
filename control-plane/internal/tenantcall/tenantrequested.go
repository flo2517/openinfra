package tenantcall

// TenantRequestedHolds is the TENANT_REQUESTED reason (ADR-039 Amendment 3,
// B4): the lease is Completed, its terminal block N is at or before the
// anchor, and block N holds the consumer's direct request_completion for this
// lease. The caller passes the result FindCompletion gave for block N; only
// Found counts. The terminal block is read from TerminalLeaseBlocks.
func TenantRequestedHolds(l Lease, terminalBlock, anchorBlock uint32, inTerminalBlock Result) bool {
	return l.State == LeaseCompleted && terminalBlock <= anchorBlock && inTerminalBlock == Found
}
