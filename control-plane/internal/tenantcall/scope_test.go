package tenantcall

import "testing"

var (
	scopeConsumer = Account{0x22}
	scopeBridge   = Account{0xB1}
	scopeHash     = [32]byte{0x33}
)

func TestScopeFollowsTheVersionOfTheOneCall(t *testing.T) {
	one := func(v uint8) []ScheduleCall {
		return []ScheduleCall{{Signer: scopeConsumer, Hash: scopeHash, Version: v}}
	}
	if got := ScheduleScope(one(2), scopeHash, scopeConsumer, Account{}); got != ScopeTenantSigned {
		t.Fatalf("version 2 signed by the consumer = %v", got)
	}
	if got := ScheduleScope(one(1), scopeHash, scopeConsumer, Account{}); got != ScopeCustodial {
		t.Fatalf("version 1 = %v", got)
	}
}

func TestScopeIsNotVerifiedWithZeroOrTwoCalls(t *testing.T) {
	none := []ScheduleCall{}
	two := []ScheduleCall{
		{Signer: scopeConsumer, Hash: scopeHash, Version: 1},
		{Signer: scopeConsumer, Hash: scopeHash, Version: 2},
	}
	if ScheduleScope(none, scopeHash, scopeConsumer, Account{}) != ScopeNotVerified {
		t.Fatal("no call must be not verified")
	}
	if ScheduleScope(two, scopeHash, scopeConsumer, Account{}) != ScopeNotVerified {
		t.Fatal("a version 1 and a version 2 call together must be not verified")
	}
}

func TestOtherHashesAndSignersDoNotCount(t *testing.T) {
	calls := []ScheduleCall{
		{Signer: scopeConsumer, Hash: [32]byte{0x99}, Version: 2},
		{Signer: Account{0x55}, Hash: scopeHash, Version: 2},
	}
	if ScheduleScope(calls, scopeHash, scopeConsumer, Account{}) != ScopeNotVerified {
		t.Fatal("a call for another hash or another signer must not count")
	}
}

func TestTheBridgeAccountForcesCustodial(t *testing.T) {
	calls := []ScheduleCall{{Signer: scopeConsumer, Hash: scopeHash, Version: 2}}
	if got := ScheduleScope(calls, scopeHash, scopeConsumer, scopeConsumer); got != ScopeCustodial {
		t.Fatalf("a configured bridge account must force custodial, got %v", got)
	}
}
