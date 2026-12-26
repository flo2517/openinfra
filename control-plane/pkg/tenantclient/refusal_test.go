package tenantclient

import (
	"bytes"
	"context"
	"encoding/binary"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/openinfra/network/internal/blockchainbridge"
)

func TestRefusalMessageSaysWhatTheCustomerCanDo(t *testing.T) {
	for reason, wants := range map[string][]string{
		"Scheduling.NoEligibleProvider":       {"no provider matches", "try again later"},
		"Scheduling.InsufficientDepositFunds": {"deposit", "Add funds"},
		"BadOrigin":                           {"BadOrigin"},
	} {
		msg := RefusalMessage(reason)
		for _, want := range append(wants, "refused the order", "Only the transaction fee was charged") {
			if !strings.Contains(msg, want) {
				t.Errorf("%s: message %q lacks %q", reason, msg, want)
			}
		}
	}
}

// The lease is still there after a refused cancel: no message may say that nothing was created.
func TestCancelRefusalNeverSaysThereIsNoLease(t *testing.T) {
	for _, reason := range []string{"Scheduling.AlreadyDeployConfirmed", "Scheduling.LeaseNotCancellable",
		"Scheduling.NotTheLeaseConsumer", "Scheduling.UnknownLease", "BadOrigin"} {
		msg := CancelRefusalMessage(9, reason)
		if strings.Contains(msg, "no lease") || !strings.Contains(msg, "refused to cancel lease 9") {
			t.Errorf("%s: %q", reason, msg)
		}
	}
	if msg := CancelRefusalMessage(9, "Scheduling.AlreadyDeployConfirmed"); !strings.Contains(msg, "stop it again") {
		t.Errorf("a lease that runs is stopped again: %q", msg)
	}
}

// failedEvents is System.Events with a module error of pallet_scheduling for the extrinsic at index 0.
func failedEvents(code byte) []byte {
	return []byte{4, 0, 0, 0, 0, 0, 0, 1, 3, SchedulingPalletIndex, code, 0, 0, 0, 0}
}

func refusalClient(t *testing.T, chain *fakeChain) *Client {
	t.Helper()
	server := httptest.NewServer(chain.handler())
	t.Cleanup(server.Close)
	client, err := NewClient(server.URL, bytes.Repeat([]byte{1}, 32), &http.Client{Timeout: 5 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	return client
}

func TestSubmitSaysRefusedOnlyWhenTheOrderIsNotPlaced(t *testing.T) {
	spec, salt := groupSpec("e2e00000-0000-4000-8000-0000000000b1"), make([]byte, SaltLen)
	specBytes, err := BuildSpecBytes(spec, salt)
	if err != nil {
		t.Fatal(err)
	}
	specHash := mustSpecHash(t, specBytes)
	submit := func(chain *fakeChain, client *Client) error {
		_, err := Submit(context.Background(), client, SubmitOptions{Spec: spec, Salt: salt,
			Params: groupParams("https://mailbox.example:8081"), NoDeliver: true,
			WaitTimeout: 20 * time.Millisecond, PollInterval: 5 * time.Millisecond})
		return err
	}

	chain := newFakeChain()
	chain.blockEvents = failedEvents(1)
	if err := submit(chain, refusalClient(t, chain)); err == nil || !strings.Contains(err.Error(), "no provider matches") {
		t.Fatalf("a refused order must say why: %v", err)
	}

	// Not in a finalized block yet: it can still succeed.
	chain = newFakeChain()
	if err := submit(chain, refusalClient(t, chain)); err == nil || strings.Contains(err.Error(), "refused") ||
		!strings.Contains(err.Error(), "did not finalize in time") {
		t.Fatalf("an order still under way must not be called refused: %v", err)
	}

	// The decision became final after the last wait, whatever the events seem to say.
	chain = newFakeChain()
	chain.blockEvents = failedEvents(1)
	client := refusalClient(t, chain)
	account := client.Account()
	chain.onBlockRead = func(f *fakeChain) {
		decision := binary.LittleEndian.AppendUint64(nil, 77)
		f.storage[blockchainbridge.MapStorageKey("Scheduling", "ScheduledWorkloads", specHash[:])] = append(decision, account[:]...)
	}
	if err := submit(chain, client); err == nil || strings.Contains(err.Error(), "refused the order") ||
		!strings.Contains(err.Error(), "lease 77") {
		t.Fatalf("a placed order must go on with its lease: %v", err)
	}
}

func TestStopFollowsALeaseThatStartedWhileItsCancelWasRefused(t *testing.T) {
	const leaseID = 9
	wait, poll := notStartedWait, notStartedPoll
	notStartedWait, notStartedPoll = 0, time.Millisecond
	defer func() { notStartedWait, notStartedPoll = wait, poll }()
	leaseKey := blockchainbridge.LeaseStorageKey(leaseID)
	record := func(state byte) []byte {
		out := make([]byte, 105)
		binary.LittleEndian.PutUint32(out[100:104], 500)
		out[104] = state
		return out
	}
	newChain := func() *fakeChain {
		chain := newFakeChain()
		chain.blockEvents = failedEvents(4) // AlreadyDeployConfirmed
		chain.storage[leaseKey] = record(LeaseStateCreated)
		chain.storage[blockchainbridge.ScheduledLeasesStorageKey(leaseID)] = []byte{1}
		return chain
	}

	chain := newChain()
	started, err := refusalClient(t, chain).cancelUnstarted(context.Background(), leaseID, time.Nanosecond)
	if started || err == nil || !strings.Contains(err.Error(), "stop it again") {
		t.Fatalf("a refused cancel must say what to do: started=%v err=%v", started, err)
	}

	chain = newChain()
	chain.onBlockRead = func(f *fakeChain) { f.storage[leaseKey] = record(LeaseStateActive) }
	started, err = refusalClient(t, chain).cancelUnstarted(context.Background(), leaseID, time.Nanosecond)
	if !started || err != nil {
		t.Fatalf("a lease that started is completed instead: started=%v err=%v", started, err)
	}
}
