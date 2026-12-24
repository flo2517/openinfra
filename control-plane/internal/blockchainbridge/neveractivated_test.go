package blockchainbridge

import (
	"bytes"
	"context"
	"encoding/binary"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// A plain lease (below 1<<32) that the chain still reads as Created is done
// once the finalized head reaches its end; nothing is submitted for it.
func TestCloseNeverActivatedPlainLeaseIsDoneOnlyAtItsEnd(t *testing.T) {
	const plain = uint64(7)
	for _, tc := range []struct {
		name string
		head uint64
		want bool
	}{
		{"before its end", 119, false},
		{"at its end", 120, true},
		{"past its end", 500, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			chain := &fakeScheduleChain{storage: map[string][]byte{}, head: tc.head}
			registrar := newScheduleTestRegistrar(t, chain)
			chain.put(leaseStorageKey(plain), leaseRecord(providerAccount(0x42), registrar.Account(), [32]byte{}))
			done, err := registrar.CloseNeverActivatedLease(context.Background(), plain)
			if err != nil {
				t.Fatal(err)
			}
			if done != tc.want || len(chain.submitted) != 0 {
				t.Fatalf("done = %v (want %v), submitted %d; a plain lease must never submit", done, tc.want, len(chain.submitted))
			}
		})
	}
}

// A lease that finalized storage no longer reads as Created is not closed here:
// the caller's EnsureLeaseCompleted decides.
func TestCloseNeverActivatedLeaseLeavesAnActiveLeaseAlone(t *testing.T) {
	chain := &fakeScheduleChain{storage: map[string][]byte{}, head: 500}
	registrar := newScheduleTestRegistrar(t, chain)
	value := leaseRecord(providerAccount(0x42), registrar.Account(), [32]byte{})
	value[104] = 1 // Active
	chain.put(leaseStorageKey(7), value)
	done, err := registrar.CloseNeverActivatedLease(context.Background(), 7)
	if err != nil || done || len(chain.submitted) != 0 {
		t.Fatalf("done = %v, err = %v, submitted %d; an Active lease is not closed here", done, err, len(chain.submitted))
	}
}

// A lease with no row at all is already gone.
func TestCloseNeverActivatedAbsentLeaseIsDone(t *testing.T) {
	chain := &fakeScheduleChain{storage: map[string][]byte{}, head: 500}
	registrar := newScheduleTestRegistrar(t, chain)
	done, err := registrar.CloseNeverActivatedLease(context.Background(), 7)
	if err != nil || !done || len(chain.submitted) != 0 {
		t.Fatalf("done = %v, err = %v, submitted %d; want done with nothing submitted", done, err, len(chain.submitted))
	}
}

// A scheduled lease this Control Plane is the consumer of is cancelled with
// cancel_unstarted_lease, and is done once its scheduling record is gone.
func TestCloseNeverActivatedOwnScheduledLeaseIsCancelled(t *testing.T) {
	chain := &fakeScheduleChain{storage: map[string][]byte{}, head: 900}
	registrar := newScheduleTestRegistrar(t, chain)
	chain.put(leaseStorageKey(releaseLease), leaseRecord(providerAccount(0x42), registrar.Account(), [32]byte{}))
	installSchedulingRecord(chain, releaseLease, 900)
	chain.onSubmit = func(c *fakeScheduleChain) { c.del(ScheduledLeasesStorageKey(releaseLease)) }

	done, err := registrar.CloseNeverActivatedLease(context.Background(), releaseLease)
	if err != nil {
		t.Fatal(err)
	}
	if !done || len(chain.submitted) != 1 {
		t.Fatalf("done = %v, submitted %d; want done after one submission", done, len(chain.submitted))
	}
	want := binary.LittleEndian.AppendUint64([]byte{schedulingPalletIndex, cancelUnstartedLeaseCallIndex}, releaseLease)
	if !bytes.Contains(chain.submitted[0], want) {
		t.Fatalf("submitted extrinsic does not carry cancel_unstarted_lease(%d) bytes %x", releaseLease, want)
	}
}

// A scheduled lease another consumer owns is never cancelled: after its timeout
// it is abandoned, and before that nothing is submitted.
func TestCloseNeverActivatedOtherConsumersScheduledLeaseIsNeverCancelled(t *testing.T) {
	other := providerAccount(0x99)
	for _, tc := range []struct {
		name          string
		head          uint64
		wantSubmitted int
		wantDone      bool
	}{
		{"before the timeout", 900, 0, false},
		{"after the timeout", 900 + deploymentTimeoutBlocks, 1, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			chain := &fakeScheduleChain{storage: map[string][]byte{}, head: tc.head}
			registrar := newScheduleTestRegistrar(t, chain)
			chain.put(leaseStorageKey(releaseLease), leaseRecord(providerAccount(0x42), other, [32]byte{}))
			installSchedulingRecord(chain, releaseLease, 900)
			chain.onSubmit = func(c *fakeScheduleChain) { c.del(ScheduledLeasesStorageKey(releaseLease)) }

			done, err := registrar.CloseNeverActivatedLease(context.Background(), releaseLease)
			if err != nil {
				t.Fatal(err)
			}
			if done != tc.wantDone || len(chain.submitted) != tc.wantSubmitted {
				t.Fatalf("done = %v, submitted %d; want done %v, submitted %d", done, len(chain.submitted), tc.wantDone, tc.wantSubmitted)
			}
			if tc.wantSubmitted == 1 {
				want := binary.LittleEndian.AppendUint64([]byte{schedulingPalletIndex, abandonUnstartedLeaseCallIndex}, releaseLease)
				if !bytes.Contains(chain.submitted[0], want) {
					t.Fatalf("submitted extrinsic is not abandon_unstarted_lease(%d)", releaseLease)
				}
			}
		})
	}
}

// Source drift guard: cancel_unstarted_lease's call index in pallet-scheduling
// must match cancelUnstartedLeaseCallIndex.
func TestCancelUnstartedLeaseCallIndexMatchesThePallet(t *testing.T) {
	pallet, err := os.ReadFile(filepath.Join("..", "..", "..", "blockchain", "pallets", "scheduling", "src", "lib.rs"))
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(string(pallet), "\n")
	fn := -1
	for i, line := range lines {
		if strings.Contains(line, "pub fn cancel_unstarted_lease(") {
			fn = i
			break
		}
	}
	if fn < 0 {
		t.Fatal("pallet-scheduling has no `pub fn cancel_unstarted_lease(`")
	}
	pattern := regexp.MustCompile(`#\[(?:pallet::)?call_index\((\d+)\)\]`)
	for i := fn - 1; i >= fn-6 && i >= 0; i-- {
		if match := pattern.FindStringSubmatch(lines[i]); match != nil {
			if match[1] != "6" || cancelUnstartedLeaseCallIndex != 6 {
				t.Fatalf("cancel_unstarted_lease call_index is %s, cancelUnstartedLeaseCallIndex = %d", match[1], cancelUnstartedLeaseCallIndex)
			}
			return
		}
	}
	t.Fatal("cancel_unstarted_lease has no explicit call_index above it")
}
