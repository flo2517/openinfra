package blockchainbridge

import (
	"bytes"
	"context"
	"encoding/binary"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"
)

// createdEnd is the end block of the lease fixture leaseStorageRecord writes.
const createdEnd = uint64(100 + leaseTestDuration)

// A plain lease still Created before its end is closed with one call, however
// many sweeps see it before that call is final; its new end then settles it.
func TestEndStoppedPlainCreatedLeaseIsClosed(t *testing.T) {
	const leaseID = uint64(31)
	chain := &fakeScheduleChain{storage: map[string][]byte{}, head: createdEnd - 1}
	registrar := newLeaseTestRegistrar(t, chain)
	chain.put(leaseStorageKey(leaseID), leaseStorageRecord(providerAccount(0x11), registrar.account, [32]byte{4}, leaseStateCreated))
	for range 2 {
		got, err := registrar.EndStoppedLease(context.Background(), leaseID, [32]byte{4}, false)
		if err != nil || got != LeaseWaitsForEnd {
			t.Fatalf("before its end: got %s, err %v; want %s", got, err, LeaseWaitsForEnd)
		}
	}
	want := binary.LittleEndian.AppendUint64([]byte{leasePalletIndex, closeUnstartedLeaseCallIndex}, leaseID)
	if len(chain.submitted) != 1 || !bytes.Contains(chain.submitted[0], want) {
		t.Fatalf("submitted %x, want one close_unstarted_lease(%d)", chain.submitted, leaseID)
	}

	chain.head = createdEnd
	got, err := registrar.EndStoppedLease(context.Background(), leaseID, [32]byte{4}, false)
	if err != nil || got != LeaseNothingToEnd || len(chain.submitted) != 1 {
		t.Fatalf("at its end: got %s, err %v, %d submissions; want %s and no other call", got, err, len(chain.submitted), LeaseNothingToEnd)
	}
}

// The case that matters most: a plain lease still Created whose provider
// activates it late is completed by the next sweep, not left open.
func TestEndStoppedPlainLeaseActivatedLateIsCompleted(t *testing.T) {
	const leaseID = uint64(31)
	chain := &fakeScheduleChain{storage: map[string][]byte{}, head: createdEnd - 1}
	registrar := newLeaseTestRegistrar(t, chain)
	chain.put(leaseStorageKey(leaseID), leaseStorageRecord(providerAccount(0x11), registrar.account, [32]byte{4}, leaseStateCreated))

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if got, err := registrar.EndStoppedLease(ctx, leaseID, [32]byte{4}, false); err != nil || got != LeaseWaitsForEnd {
		t.Fatalf("before the activation: got %s, err %v; want %s", got, err, LeaseWaitsForEnd)
	}

	activateAsProvider(chain, leaseID)
	chain.onSubmit = func(*fakeScheduleChain) { setLeaseState(chain, leaseID, leaseStateCompleted) }
	got, err := registrar.EndStoppedLease(ctx, leaseID, [32]byte{4}, false)
	if err != nil {
		t.Fatal(err)
	}
	if got != LeaseEnded || len(chain.submitted) != 2 {
		t.Fatalf("after a late activation: got %s with %d submissions, want %s with 2", got, len(chain.submitted), LeaseEnded)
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

	if got, err := registrar.EndStoppedLease(ctx, releaseLease, [32]byte{4}, false); err != nil || got != LeaseNothingToEnd {
		t.Fatalf("record gone: got %s, err %v; want %s", got, err, LeaseNothingToEnd)
	}

	installSchedulingRecord(chain, releaseLease, 100)
	confirmDeployment(chain, releaseLease, 101)
	if got, err := registrar.EndStoppedLease(ctx, releaseLease, [32]byte{4}, false); err != nil || got != LeaseWaitsForEnd {
		t.Fatalf("confirmed before its end: got %s, err %v; want %s", got, err, LeaseWaitsForEnd)
	}

	chain.head = createdEnd
	if got, err := registrar.EndStoppedLease(ctx, releaseLease, [32]byte{4}, false); err != nil || got != LeaseNothingToEnd {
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

// Source drift guard: the call indexes must match the pallets'.
func TestUnstartedLeaseCallIndexesMatchThePallets(t *testing.T) {
	for _, tc := range []struct {
		pallet, call string
		index        int
	}{
		{"scheduling", "cancel_unstarted_lease", cancelUnstartedLeaseCallIndex},
		{"lease", "close_unstarted_lease", closeUnstartedLeaseCallIndex},
	} {
		source, err := os.ReadFile(filepath.Join("..", "..", "..", "blockchain", "pallets", tc.pallet, "src", "lib.rs"))
		if err != nil {
			t.Fatal(err)
		}
		pattern := regexp.MustCompile(`#\[pallet::call_index\((\d+)\)\]\s*#\[pallet::weight\([^\n]*\)\]\s*pub fn ` + tc.call + `\(`)
		match := pattern.FindStringSubmatch(string(source))
		if match == nil {
			t.Fatalf("pallet-%s has no `pub fn %s(` below an explicit call index", tc.pallet, tc.call)
		}
		if match[1] != strconv.Itoa(tc.index) {
			t.Fatalf("%s has call index %s, this package says %d", tc.call, match[1], tc.index)
		}
	}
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
