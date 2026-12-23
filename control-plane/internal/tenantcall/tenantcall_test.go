package tenantcall

import (
	"errors"
	"testing"
)

var consumer = Account{0xC0}
var key = Account{0x4B}

func TestPlainCallCountsForItsSigner(t *testing.T) {
	a, err := Of(Extrinsic{Signer: consumer, Outer: &Call{Name: "lease.request_completion", Succeeded: true}, Succeeded: true})
	if err != nil || a.Account != consumer {
		t.Fatalf("got %+v, %v", a, err)
	}
}

// C8: a direct call counts even when its outcome is not recorded as success.
func TestDirectCallIsFoundWithoutASuccessCheck(t *testing.T) {
	r, err := FindCompletion([]Extrinsic{{Signer: consumer, Outer: &Call{Name: "lease.request_completion", Succeeded: false}, Succeeded: false}}, consumer)
	if err != nil || r != Found {
		t.Fatalf("result=%v err=%v", r, err)
	}
}

func TestOtherAccountsCallIsNotFound(t *testing.T) {
	other := Account{0x01}
	r, err := FindCompletion([]Extrinsic{{Signer: other, Outer: &Call{Name: "lease.request_completion", Succeeded: true}, Succeeded: true}}, consumer)
	if err != nil || r != NotFound {
		t.Fatalf("result=%v err=%v", r, err)
	}
}

func TestActAsCountsForTheIdentityNotTheKey(t *testing.T) {
	a, err := Of(Extrinsic{Signer: key, Wrapper: WrapperActAs, Identity: consumer,
		Inner: &Call{Name: "lease.request_completion", Succeeded: true}, Succeeded: true})
	if err != nil || a.Account != consumer {
		t.Fatalf("acting account must be the identity, got %+v, %v", a, err)
	}
}

// C11: a wrapped call is looked at only when no direct call gives a result.
func TestAWrappedCallAloneIsNotVerified(t *testing.T) {
	r, err := FindCompletion([]Extrinsic{{Signer: key, Wrapper: WrapperActAs, Identity: consumer,
		Inner: &Call{Name: "lease.request_completion", Succeeded: true}, Succeeded: true}}, consumer)
	if err != nil || r != WrappedOnly {
		t.Fatalf("result=%v err=%v", r, err)
	}
}

// C11: a failing wrapped call next to a direct call must not change the result.
func TestAFailingWrappedCallDoesNotBeatADirectCall(t *testing.T) {
	block := []Extrinsic{
		{Signer: key, Wrapper: WrapperActAs, Identity: consumer,
			Inner: &Call{Name: "lease.request_completion", Succeeded: false}, Succeeded: false},
		{Signer: consumer, Outer: &Call{Name: "lease.request_completion", Succeeded: true}, Succeeded: true},
	}
	r, err := FindCompletion(block, consumer)
	if err != nil || r != Found {
		t.Fatalf("result=%v err=%v", r, err)
	}
}

func TestUnknownWrapperIsRefusedNotSkipped(t *testing.T) {
	block := []Extrinsic{
		{Signer: key, Wrapper: "unknown.wrap", Inner: &Call{Name: "lease.request_completion", Succeeded: true}, Succeeded: true},
		{Signer: consumer, Outer: &Call{Name: "lease.request_completion", Succeeded: true}, Succeeded: true},
	}
	r, err := FindCompletion(block, consumer)
	if !errors.Is(err, ErrUnknownWrapper) || r != NotFound {
		t.Fatalf("an unknown wrapper must be refused, result=%v err=%v", r, err)
	}
}

func TestNoCallIsAnError(t *testing.T) {
	if _, err := Of(Extrinsic{Signer: consumer}); err == nil {
		t.Fatal("an extrinsic with no call must be an error")
	}
}

// C9: a provider with key history and a different signer is not verified,
// never failed; without history the same signer fails.
func TestAProviderWithKeyHistoryIsNeverShownAsFailed(t *testing.T) {
	provider := Account{0x77}
	signer := Account{0x88}
	if got := CheckSigner(signer, provider, true); got != SignerNotVerified {
		t.Fatalf("with history: %v", got)
	}
	if got := CheckSigner(signer, provider, false); got != SignerFails {
		t.Fatalf("without history: %v", got)
	}
	if got := CheckSigner(provider, provider, true); got != SignerMatches {
		t.Fatalf("matching signer: %v", got)
	}
}
