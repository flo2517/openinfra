package tenantcall

import (
	"errors"
	"testing"
)

var consumer = Account{0xC0}
var key = Account{0x4B}

func TestPlainCallCountsForItsSigner(t *testing.T) {
	a, err := Of(Extrinsic{Signer: consumer, Outer: &Call{Name: "lease.request_completion", Succeeded: true}, Succeeded: true})
	if err != nil || a.Account != consumer || !a.Succeeded {
		t.Fatalf("got %+v, %v", a, err)
	}
}

func TestFailedPlainCallDoesNotCount(t *testing.T) {
	found, err := FindCompletion([]Extrinsic{{Signer: consumer, Outer: &Call{Name: "lease.request_completion", Succeeded: false}, Succeeded: false}}, consumer)
	if err != nil || found {
		t.Fatalf("found=%v err=%v", found, err)
	}
}

func TestActAsCountsForTheIdentityNotTheKey(t *testing.T) {
	a, err := Of(Extrinsic{Signer: key, Wrapper: WrapperActAs, Identity: consumer,
		Inner: &Call{Name: "lease.request_completion", Succeeded: true}, Succeeded: true})
	if err != nil || a.Account != consumer {
		t.Fatalf("acting account must be the identity, got %+v, %v", a, err)
	}
}

func TestActAsWithFailingInnerDoesNotCount(t *testing.T) {
	found, err := FindCompletion([]Extrinsic{{Signer: key, Wrapper: WrapperActAs, Identity: consumer,
		Inner: &Call{Name: "lease.request_completion", Succeeded: false}, Succeeded: false}}, consumer)
	if err != nil || found {
		t.Fatalf("found=%v err=%v", found, err)
	}
}

func TestUnknownWrapperIsRefusedNotSkipped(t *testing.T) {
	block := []Extrinsic{
		{Signer: key, Wrapper: "unknown.wrap", Inner: &Call{Name: "lease.request_completion", Succeeded: true}, Succeeded: true},
		{Signer: consumer, Outer: &Call{Name: "lease.request_completion", Succeeded: true}, Succeeded: true},
	}
	found, err := FindCompletion(block, consumer)
	if !errors.Is(err, ErrUnknownWrapper) || found {
		t.Fatalf("an unknown wrapper must be refused, found=%v err=%v", found, err)
	}
}

func TestNoCallIsAnError(t *testing.T) {
	if _, err := Of(Extrinsic{Signer: consumer}); err == nil {
		t.Fatal("an extrinsic with no call must be an error")
	}
}

func TestOtherAccountsCallDoesNotCount(t *testing.T) {
	other := Account{0x01}
	found, err := FindCompletion([]Extrinsic{{Signer: other, Outer: &Call{Name: "lease.request_completion", Succeeded: true}, Succeeded: true}}, consumer)
	if err != nil || found {
		t.Fatalf("found=%v err=%v", found, err)
	}
}
