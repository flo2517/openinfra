package blockchainbridge

// schedulingErrorNames are pallet_scheduling::Error's variants in source order
// (blockchain/pallets/scheduling/src/lib.rs). A module error's code indexes
// it. A test pins this list to the source.
var schedulingErrorNames = []string{
	"OnChainSchedulingDisabled", "NoEligibleProvider", "UnknownLease", "WorkloadIdTaken",
	"AlreadyDeployConfirmed", "DeploymentTimeoutNotElapsed", "TooManySchedulableProviders",
	"LeaseIdAllocationFailed", "InvalidMinReputationBps", "InvalidSpecVersion",
	"NotTheScheduledProvider", "LeaseTerminalOrExpired", "TooManyPendingLeases",
	"InsufficientDepositFunds", "LeaseNotStarted", "NotTheLeaseConsumer", "LeaseNotCancellable",
	"InsufficientDistinctProviders", "EmptyReplicaGroup", "DuplicateReplicaHash",
	"GroupCommitmentTaken", "ReplicaGroupBoundExceeded", "DeliveriesLengthMismatch",
	"EmptyReplicaDelivery", "CustodialGroupTakesNoDelivery", "LeaseDisputed",
}
