package tenantcall

// Scope is what one block says about the lease's scheduling (ADR-039
// Amendment 3, rule 1).
type Scope int

const (
	// ScopeNotVerified: no scheduling call, or more than one, for this lease's
	// resource hash, or a signer that is neither the consumer nor the bridge.
	ScopeNotVerified Scope = iota
	// ScopeTenantSigned: exactly one version 2 call, signed by the consumer.
	ScopeTenantSigned
	// ScopeCustodial: exactly one version 1 call, or any call signed by the
	// configured bridge account. Reported as "custodial, no tenant signature".
	ScopeCustodial
)

// ScheduleCall is one schedule_workload call read from a block, with the
// fields this rule needs. The version is read from the call's arguments by the
// caller; the argument layout is pinned by a captured fixture before use.
type ScheduleCall struct {
	Signer  Account
	Hash    [32]byte
	Version uint8
}

// ScheduleScope applies the scope rule to a block's schedule calls. The
// result does not depend on order. A bridge account forces custodial, because
// the bridge can also sign version 2 calls.
func ScheduleScope(calls []ScheduleCall, resourceHash [32]byte, consumer, bridge Account) Scope {
	// Decided before any call is counted: a lease whose consumer is the
	// configured bridge account is custodial, with or without a schedule call
	// (create_lease leases have none).
	if bridge != (Account{}) && consumer == bridge {
		return ScopeCustodial
	}
	var match []ScheduleCall
	for _, c := range calls {
		if c.Hash == resourceHash && c.Signer == consumer {
			match = append(match, c)
		}
	}
	if len(match) != 1 {
		return ScopeNotVerified
	}
	switch match[0].Version {
	case 2:
		return ScopeTenantSigned
	case 1:
		return ScopeCustodial
	default:
		return ScopeNotVerified
	}
}
