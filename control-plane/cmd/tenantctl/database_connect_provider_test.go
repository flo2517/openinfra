package main

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/openinfra/network/pkg/tenantclient"
)

type fakeLeases struct {
	lease tenantclient.FinalizedLease
	found bool
	err   error
}

func (f fakeLeases) Lease(context.Context, uint64) (tenantclient.FinalizedLease, bool, error) {
	return f.lease, f.found, f.err
}

func TestTheDatabasesProviderIsKnownBeforeAContainerIsOrdered(t *testing.T) {
	spec, provider := [32]byte{1}, [32]byte{2}
	placed := t.TempDir()
	if err := writeDatabaseLease(placed, 7, spec); err != nil {
		t.Fatal(err)
	}
	waiting := t.TempDir()
	if err := writeDatabaseLease(waiting, 0, spec); err != nil {
		t.Fatal(err)
	}
	live := func(state byte) fakeLeases {
		return fakeLeases{found: true, lease: tenantclient.FinalizedLease{Provider: provider, ResourceHash: spec, State: state}}
	}
	other := live(tenantclient.LeaseStateActive)
	other.lease.ResourceHash = [32]byte{9}
	for name, c := range map[string]struct {
		dir   string
		chain fakeLeases
		ok    bool
	}{
		"placed":              {placed, live(tenantclient.LeaseStateCreated), true},
		"running":             {placed, live(tenantclient.LeaseStateActive), true},
		"completed":           {placed, live(tenantclient.LeaseStateCompleted), false},
		"expired":             {placed, live(tenantclient.LeaseStateExpired), false},
		"another chain":       {placed, other, false},
		"unknown lease":       {placed, fakeLeases{}, false},
		"no answer":           {placed, fakeLeases{err: errors.New("down")}, false},
		"not placed yet":      {waiting, live(tenantclient.LeaseStateActive), false},
		"no lease in the dir": {t.TempDir(), live(tenantclient.LeaseStateActive), false},
	} {
		got, err := databaseLeaseProvider(context.Background(), c.chain, c.dir)
		if (err == nil) != c.ok || (c.ok && got != provider) {
			t.Errorf("%s: provider %x, error %v", name, got, err)
		}
	}
}

func TestAContainerOnAnotherProviderIsNotDelivered(t *testing.T) {
	database, elsewhere := [32]byte{2}, [32]byte{3}
	refused := errors.New("refused by the other check")
	check := sameProviderCheck(database, func(context.Context, [32]byte) error { return refused })
	if err := check(context.Background(), elsewhere); !errors.Is(err, errOtherProvider) || !strings.Contains(err.Error(), fmt.Sprintf("%x", database)) {
		t.Errorf("another provider: %v", err)
	}
	if err := check(context.Background(), database); !errors.Is(err, refused) {
		t.Errorf("the other check must still run: %v", err)
	}
	if err := sameProviderCheck(database, nil)(context.Background(), database); err != nil {
		t.Errorf("the database's provider: %v", err)
	}
}

func TestTheTextsSayWhatIsPaidAndWhatComesBack(t *testing.T) {
	for text, wants := range map[string][]string{
		connectProviderNotice([32]byte{0xab}): {"ab00", "delivers nothing", "fees are not returned", "Fund the escrow only after"},
		otherProviderAdvice(7):                {"Do not fund the escrow of lease 7", "tenantctl stop", "whole deposit", "without --workload-id"},
		signerRefusalMoney(7, "w"):            {"Do not fund the escrow of lease 7", "--workload-id w"},
	} {
		for _, want := range wants {
			if !strings.Contains(text, want) {
				t.Errorf("%q is missing in: %s", want, text)
			}
		}
	}
}
