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
	"time"
)

// createdEnd is the end block of the lease fixture leaseStorageRecord writes.
const createdEnd = uint64(100 + leaseTestDuration)

// A plain lease still Created before its end waits: the provider may yet
// activate it, so the janitor keeps it open. Nothing is submitted for it.
func TestEndStoppedPlainCreatedLeaseWaitsUntilItsEnd(t *testing.T) {
	const leaseID = uint64(31)
	for _, tc := range []struct {
		name string
		head uint64
		want LeaseEnd
	}{
		{"one block before its end", createdEnd - 1, LeaseWaitsForEnd},
		{"at its end", createdEnd, LeaseNothingToEnd},
	} {
		t.Run(tc.name, func(t *testing.T) {
			chain := &fakeScheduleChain{storage: map[string][]byte{}, head: tc.head}
			registrar := newLeaseTestRegistrar(t, chain)
			chain.put(leaseStorageKey(leaseID), leaseStorageRecord(providerAccount(0x11), registrar.account, [32]byte{4}, leaseStateCreated))
			got, err := registrar.EndStoppedLease(context.Background(), leaseID, false)
			if err != nil {
				t.Fatal(err)
			}
			if got != tc.want || len(chain.submitted) != 0 {
				t.Fatalf("got %s with %d submissions, want %s and none", got, len(chain.submitted), tc.want)
			}
		})
	}
}

// The case that matters most: a plain lease still Created whose provider
// activates it late is completed by the next sweep, not left open.
func TestEndStoppedPlainLeaseActivatedLateIsCompleted(t *testing.T) {
	const leaseID = uint64(31)
	chain := &fakeScheduleChain{storage: map[string][]byte{}, head: createdEnd - 1}
	registrar := newLeaseTestRegistrar(t, chain)
	chain.put(leaseStorageKey(leaseID), leaseStorageRecord(providerAccount(0x11), registrar.account, [32]byte{4}, leaseStateCreated))
	chain.onSubmit = func(*fakeScheduleChain) { setLeaseState(chain, leaseID, leaseStateCompleted) }

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if got, err := registrar.EndStoppedLease(ctx, leaseID, false); err != nil || got != LeaseWaitsForEnd {
		t.Fatalf("before the activation: got %s, err %v; want %s", got, err, LeaseWaitsForEnd)
	}

	activateAsProvider(chain, leaseID)
	got, err := registrar.EndStoppedLease(ctx, leaseID, false)
	if err != nil {
		t.Fatal(err)
	}
	if got != LeaseEnded || len(chain.submitted) != 1 {
		t.Fatalf("after a late activation: got %s with %d submissions, want %s with 1", got, len(chain.submitted), LeaseEnded)
	}
}

// A scheduled lease whose scheduling record is gone is already released; a
// confirmed one is left to its end, then nothing is left to do.
func TestEndStoppedScheduledCreatedLeaseEndsWithItsRecord(t *testing.T) {
	chain := &fakeScheduleChain{storage: map[string][]byte{}, head: createdEnd - 1}
	registrar := newLeaseTestRegistrar(t, chain)
	chain.put(leaseStorageKey(releaseLease), leaseStorageRecord(providerAccount(0x11), registrar.account, [32]byte{4}, leaseStateCreated))
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	if got, err := registrar.EndStoppedLease(ctx, releaseLease, false); err != nil || got != LeaseNothingToEnd {
		t.Fatalf("record gone: got %s, err %v; want %s", got, err, LeaseNothingToEnd)
	}

	installSchedulingRecord(chain, releaseLease, 100)
	confirmDeployment(chain, releaseLease, 101)
	if got, err := registrar.EndStoppedLease(ctx, releaseLease, false); err != nil || got != LeaseWaitsForEnd {
		t.Fatalf("confirmed before its end: got %s, err %v; want %s", got, err, LeaseWaitsForEnd)
	}

	chain.head = createdEnd
	if got, err := registrar.EndStoppedLease(ctx, releaseLease, false); err != nil || got != LeaseNothingToEnd {
		t.Fatalf("confirmed at its end: got %s, err %v; want %s", got, err, LeaseNothingToEnd)
	}
	if len(chain.submitted) != 0 {
		t.Fatalf("a Created lease must never be submitted for: %d submissions", len(chain.submitted))
	}
}

// A scheduled lease this Control Plane is the consumer of is cancelled once the
// cancel-fee window has passed, so the whole deposit comes back. Before it,
// nothing is submitted.
func TestReleaseOwnScheduledLeaseCancelsOnlyAfterTheFeeWindow(t *testing.T) {
	for _, tc := range []struct {
		name          string
		head          uint64
		wantOutcome   ReleaseOutcome
		wantSubmitted int
	}{
		{"one block before the window", 900 + cancelFeeWindowBlocks - 1, ReleaseNotYetDue, 0},
		{"at the window", 900 + cancelFeeWindowBlocks, ReleaseReleased, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			chain := &fakeScheduleChain{storage: map[string][]byte{}, head: tc.head}
			registrar := newScheduleTestRegistrar(t, chain)
			chain.put(leaseStorageKey(releaseLease), leaseStorageRecord(providerAccount(0x11), registrar.account, [32]byte{4}, leaseStateCreated))
			installSchedulingRecord(chain, releaseLease, 900)
			chain.onSubmit = func(c *fakeScheduleChain) { c.del(ScheduledLeasesStorageKey(releaseLease)) }

			result, err := registrar.ReleaseUnstartedLease(context.Background(), releaseLease)
			if err != nil {
				t.Fatal(err)
			}
			if result.Outcome != tc.wantOutcome || len(chain.submitted) != tc.wantSubmitted {
				t.Fatalf("outcome %v with %d submissions, want %v with %d", result.Outcome, len(chain.submitted), tc.wantOutcome, tc.wantSubmitted)
			}
			if tc.wantSubmitted == 1 {
				want := binary.LittleEndian.AppendUint64([]byte{schedulingPalletIndex, cancelUnstartedLeaseCallIndex}, releaseLease)
				if !bytes.Contains(chain.submitted[0], want) {
					t.Fatalf("submitted extrinsic does not carry cancel_unstarted_lease(%d) bytes %x", releaseLease, want)
				}
			}
		})
	}
}

// A scheduled lease another consumer owns is never cancelled: it is abandoned
// after the deployment timeout, as before.
func TestReleaseOtherConsumersScheduledLeaseAbandonsAfterTheTimeout(t *testing.T) {
	other := providerAccount(0x99)
	chain := &fakeScheduleChain{storage: map[string][]byte{}, head: 900 + deploymentTimeoutBlocks - 1}
	registrar := newScheduleTestRegistrar(t, chain)
	chain.put(leaseStorageKey(releaseLease), leaseStorageRecord(providerAccount(0x11), other, [32]byte{4}, leaseStateCreated))
	installSchedulingRecord(chain, releaseLease, 900)
	chain.onSubmit = func(c *fakeScheduleChain) { c.del(ScheduledLeasesStorageKey(releaseLease)) }

	if result, err := registrar.ReleaseUnstartedLease(context.Background(), releaseLease); err != nil || result.Outcome != ReleaseNotYetDue || len(chain.submitted) != 0 {
		t.Fatalf("before the timeout: outcome %v, err %v, submitted %d", result.Outcome, err, len(chain.submitted))
	}
	chain.head = 900 + deploymentTimeoutBlocks
	result, err := registrar.ReleaseUnstartedLease(context.Background(), releaseLease)
	if err != nil || result.Outcome != ReleaseReleased || len(chain.submitted) != 1 {
		t.Fatalf("after the timeout: outcome %v, err %v, submitted %d", result.Outcome, err, len(chain.submitted))
	}
	want := binary.LittleEndian.AppendUint64([]byte{schedulingPalletIndex, abandonUnstartedLeaseCallIndex}, releaseLease)
	if !bytes.Contains(chain.submitted[0], want) {
		t.Fatalf("submitted extrinsic is not abandon_unstarted_lease(%d)", releaseLease)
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

// Source drift guard: the cancel-fee window must match the runtime's
// CancelFeeWindow (10 * MINUTES) at its block time.
func TestCancelFeeWindowMatchesTheRuntime(t *testing.T) {
	runtime, err := os.ReadFile(filepath.Join("..", "..", "..", "blockchain", "runtime", "src", "lib.rs"))
	if err != nil {
		t.Fatal(err)
	}
	text := string(runtime)
	for _, want := range []string{"pub const BLOCK_TIME_MS: u64 = 3_000;", "pub const CancelFeeWindow: u32 = 10 * MINUTES;"} {
		if !strings.Contains(text, want) {
			t.Fatalf("runtime no longer has %q; cancelFeeWindowBlocks = %d must be recomputed", want, cancelFeeWindowBlocks)
		}
	}
	const blockTimeMs, minutes = 3000, 60000 / 3000
	if cancelFeeWindowBlocks != 10*minutes || 60000%blockTimeMs != 0 {
		t.Fatalf("cancelFeeWindowBlocks = %d, runtime gives %d", cancelFeeWindowBlocks, 10*minutes)
	}
}
