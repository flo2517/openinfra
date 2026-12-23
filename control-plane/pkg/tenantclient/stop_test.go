package tenantclient

import (
	"bytes"
	"context"
	"encoding/binary"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/openinfra/network/internal/blockchainbridge"
)

// request_completion(7) = pallet 12, call 2, lease id 7 as LE u64.
func TestEncodeRequestCompletionCallGoldenBytes(t *testing.T) {
	got := EncodeRequestCompletionCall(7)
	want := []byte{12, 2, 7, 0, 0, 0, 0, 0, 0, 0}
	if !bytes.Equal(got, want) {
		t.Fatalf("EncodeRequestCompletionCall(7) = %x, want %x", got, want)
	}
}

// cancel_unstarted_lease(7) = pallet 19, call 6, lease id 7 as LE u64.
func TestEncodeCancelUnstartedLeaseCallGoldenBytes(t *testing.T) {
	got := EncodeCancelUnstartedLeaseCall(7)
	want := []byte{19, 6, 7, 0, 0, 0, 0, 0, 0, 0}
	if !bytes.Equal(got, want) {
		t.Fatalf("EncodeCancelUnstartedLeaseCall(7) = %x, want %x", got, want)
	}
}

// A lease is over without having started only when it reads Created, its term has
// ended and scheduling holds no record for it. The fake chain's head is block 100.
func TestCancelledUnstartedNeedsAClosedTermAndNoSchedulingRecord(t *testing.T) {
	const leaseID = 9
	for _, tc := range []struct {
		name      string
		state     byte
		end       uint32
		scheduled bool
		want      bool
	}{
		{name: "cancelled", state: LeaseStateCreated, end: 90, want: true},
		{name: "waiting to start", state: LeaseStateCreated, end: 500, scheduled: true},
		{name: "term over but still to cancel", state: LeaseStateCreated, end: 90, scheduled: true},
		{name: "no record but term running", state: LeaseStateCreated, end: 500},
		{name: "active", state: LeaseStateActive, end: 90},
	} {
		t.Run(tc.name, func(t *testing.T) {
			chain := newFakeChain()
			record := make([]byte, 105)
			binary.LittleEndian.PutUint32(record[100:104], tc.end)
			record[104] = tc.state
			chain.storage[blockchainbridge.LeaseStorageKey(leaseID)] = record
			if tc.scheduled {
				chain.storage[blockchainbridge.ScheduledLeasesStorageKey(leaseID)] = []byte{1}
			}
			server := httptest.NewServer(chain.handler())
			defer server.Close()
			client, err := NewClient(server.URL, bytes.Repeat([]byte{1}, 32), &http.Client{Timeout: 5 * time.Second})
			if err != nil {
				t.Fatal(err)
			}

			got, err := client.CancelledUnstarted(context.Background(), leaseID)
			if err != nil {
				t.Fatal(err)
			}
			if got != tc.want {
				t.Fatalf("CancelledUnstarted = %v, want %v", got, tc.want)
			}
		})
	}
}

// Stop cancels a lease that stays Created, and completes one that starts while the
// cancel is in flight.
func TestStopCancelsAnUnstartedLeaseAndFollowsOneThatStarts(t *testing.T) {
	const leaseID = 9
	wait, poll := notStartedWait, notStartedPoll
	notStartedWait, notStartedPoll = 0, time.Millisecond
	defer func() { notStartedWait, notStartedPoll = wait, poll }()

	leaseKey := blockchainbridge.LeaseStorageKey(leaseID)
	scheduledKey := blockchainbridge.ScheduledLeasesStorageKey(leaseID)
	record := func(state byte, end uint32) []byte {
		out := make([]byte, 105)
		binary.LittleEndian.PutUint32(out[100:104], end)
		out[104] = state
		return out
	}

	for _, tc := range []struct {
		name        string
		effects     []func(*fakeChain)
		want        StopOutcome
		submissions int
	}{
		{name: "cancelled", want: StopCancelled, submissions: 1, effects: []func(*fakeChain){
			func(f *fakeChain) {
				delete(f.storage, scheduledKey)
				f.storage[leaseKey] = record(LeaseStateCreated, 100)
			},
		}},
		{name: "activated first", want: StopCompleted, submissions: 2, effects: []func(*fakeChain){
			func(f *fakeChain) { f.storage[leaseKey] = record(LeaseStateActive, 500) },
			func(f *fakeChain) { f.storage[leaseKey] = record(LeaseStateCompleted, 100) },
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			chain := newFakeChain()
			chain.storage[leaseKey] = record(LeaseStateCreated, 500)
			chain.storage[scheduledKey] = []byte{1}
			effects := tc.effects
			chain.onSubmit = func(f *fakeChain) {
				if len(effects) > 0 {
					effects[0](f)
					effects = effects[1:]
				}
			}
			server := httptest.NewServer(chain.handler())
			defer server.Close()
			client, err := NewClient(server.URL, bytes.Repeat([]byte{1}, 32), &http.Client{Timeout: 5 * time.Second})
			if err != nil {
				t.Fatal(err)
			}

			got, err := client.Stop(context.Background(), leaseID, 10*time.Second)
			if err != nil {
				t.Fatal(err)
			}
			if got != tc.want {
				t.Errorf("outcome = %v, want %v", got, tc.want)
			}
			if len(chain.submitted) != tc.submissions {
				t.Errorf("%d extrinsics submitted, want %d", len(chain.submitted), tc.submissions)
			}
		})
	}
}
