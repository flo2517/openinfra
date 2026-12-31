package blockchainbridge

import (
	"context"
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

func installSchedulingRecord(chain *fakeScheduleChain, leaseID uint64, scheduledAt uint32) {
	value := make([]byte, 0, scheduledLeaseRecordLen)
	value = append(value, make([]byte, 32)...) // workload_id_hash
	provider := providerAccount(0x42)
	value = append(value, provider[:]...)                 // provider
	value = binary.LittleEndian.AppendUint32(value, 1500) // cpu
	value = binary.LittleEndian.AppendUint64(value, 256)  // ram
	value = binary.LittleEndian.AppendUint64(value, 4)    // storage
	value = binary.LittleEndian.AppendUint32(value, scheduledAt)
	chain.put(ScheduledLeasesStorageKey(leaseID), value)
}

func confirmDeployment(chain *fakeScheduleChain, leaseID uint64, at uint32) {
	chain.put(DeployConfirmationsStorageKey(leaseID), binary.LittleEndian.AppendUint32(nil, at))
}

const releaseLease = uint64(1)<<32 + 7

// A record that is already gone (abandoned by the Agent, a third party or an
// earlier sweep) is a finished job -- and nothing is submitted for it.
func TestReleaseUnstartedLeaseAlreadyGoneSubmitsNothing(t *testing.T) {
	chain := &fakeScheduleChain{storage: map[string][]byte{}}
	registrar := newScheduleTestRegistrar(t, chain)
	result, err := registrar.ReleaseUnstartedLease(context.Background(), releaseLease)
	if err != nil {
		t.Fatal(err)
	}
	if result.Outcome != ReleaseAlreadyGone || !result.Outcome.Done() || len(chain.submitted) != 0 {
		t.Fatalf("result = %+v, submitted %d", result, len(chain.submitted))
	}
}

// A confirmed deployment is never abandoned: the lease's own terminal hook
// owns that capacity.
func TestReleaseUnstartedLeaseNeverTouchesAConfirmedDeployment(t *testing.T) {
	chain := &fakeScheduleChain{storage: map[string][]byte{}, head: 100_000}
	registrar := newScheduleTestRegistrar(t, chain)
	installSchedulingRecord(chain, releaseLease, 10)
	confirmDeployment(chain, releaseLease, 50)
	result, err := registrar.ReleaseUnstartedLease(context.Background(), releaseLease)
	if err != nil {
		t.Fatal(err)
	}
	if result.Outcome != ReleaseDeploymentConfirmed || len(chain.submitted) != 0 {
		t.Fatalf("result = %+v, submitted %d", result, len(chain.submitted))
	}
}

// Before the timeout the chain would refuse (and keep the fee), so the
// bridge does not even submit -- it reports how long to wait.
func TestReleaseUnstartedLeaseBeforeTheTimeoutWaitsAndSubmitsNothing(t *testing.T) {
	chain := &fakeScheduleChain{storage: map[string][]byte{}, head: 1000}
	registrar := newScheduleTestRegistrar(t, chain)
	installSchedulingRecord(chain, releaseLease, 900)
	result, err := registrar.ReleaseUnstartedLease(context.Background(), releaseLease)
	if err != nil {
		t.Fatal(err)
	}
	if result.Outcome != ReleaseNotYetDue || result.Outcome.Done() {
		t.Fatalf("result = %+v", result)
	}
	if result.BlocksRemaining != 900+deploymentTimeoutBlocks-1000 {
		t.Fatalf("blocks remaining = %d", result.BlocksRemaining)
	}
	if len(chain.submitted) != 0 {
		t.Fatal("nothing may be submitted before the timeout")
	}
}

// Past the timeout the bridge submits abandon_unstarted_lease and reports
// success only when the record is gone from FINALIZED storage.
func TestReleaseUnstartedLeaseAfterTheTimeoutAbandonsAndVerifiesFinalization(t *testing.T) {
	chain := &fakeScheduleChain{storage: map[string][]byte{}, head: 900 + deploymentTimeoutBlocks}
	registrar := newScheduleTestRegistrar(t, chain)
	installSchedulingRecord(chain, releaseLease, 900)
	chain.onSubmit = func(c *fakeScheduleChain) { c.del(ScheduledLeasesStorageKey(releaseLease)) }
	result, err := registrar.ReleaseUnstartedLease(context.Background(), releaseLease)
	if err != nil {
		t.Fatal(err)
	}
	if result.Outcome != ReleaseReleased || len(chain.submitted) != 1 {
		t.Fatalf("result = %+v, submitted %d", result, len(chain.submitted))
	}
}

// An abandon that never takes effect (the dispatch failed) is a bounded,
// named error -- the janitor retries on a later sweep.
func TestReleaseUnstartedLeaseThatNeverFinalizesTimesOutNamed(t *testing.T) {
	chain := &fakeScheduleChain{storage: map[string][]byte{}, head: 900 + deploymentTimeoutBlocks}
	registrar := newScheduleTestRegistrar(t, chain)
	installSchedulingRecord(chain, releaseLease, 900)
	ctx, cancel := context.WithTimeout(context.Background(), 80*time.Millisecond)
	defer cancel()
	if _, err := registrar.ReleaseUnstartedLease(ctx, releaseLease); !errors.Is(err, ErrReleaseNotFinalized) {
		t.Fatalf("err = %v, want ErrReleaseNotFinalized", err)
	}
}

// The account's lock is not held while a release waits for finality, and a second sweep joins the
// transaction that can still be included instead of signing another.
func TestReleaseUnstartedLeaseWaitsWithoutTheLockAndSubmitsOnce(t *testing.T) {
	chain := &fakeScheduleChain{storage: map[string][]byte{}, head: 900 + deploymentTimeoutBlocks}
	registrar := newScheduleTestRegistrar(t, chain)
	installSchedulingRecord(chain, releaseLease, 900)
	submitted := make(chan struct{})
	chain.onSubmit = func(*fakeScheduleChain) { close(submitted) }
	first := make(chan error, 1)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	go func() {
		_, err := registrar.ReleaseUnstartedLease(ctx, releaseLease)
		first <- err
	}()
	<-submitted

	second, stop := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer stop()
	if _, err := registrar.ReleaseUnstartedLease(second, releaseLease); !errors.Is(err, ErrReleaseNotFinalized) {
		t.Fatalf("second sweep err = %v, want ErrReleaseNotFinalized", err)
	}
	free, done := context.WithTimeout(context.Background(), time.Second)
	defer done()
	if err := registrar.lock(free); err != nil {
		t.Fatalf("the account's lock is held during the finality wait: %v", err)
	}
	registrar.mu.Unlock()

	chain.del(ScheduledLeasesStorageKey(releaseLease))
	if err := <-first; err != nil {
		t.Fatal(err)
	}
	chain.mu.Lock()
	defer chain.mu.Unlock()
	if len(chain.submitted) != 1 {
		t.Fatalf("submitted %d transactions, want 1", len(chain.submitted))
	}
}

// If a deployment gets confirmed between the check and the abandon, the chain
// refuses; that surfaces as "confirmed", never as a release.
func TestReleaseUnstartedLeaseLosingTheRaceToAConfirmationReportsConfirmed(t *testing.T) {
	chain := &fakeScheduleChain{storage: map[string][]byte{}, head: 900 + deploymentTimeoutBlocks}
	registrar := newScheduleTestRegistrar(t, chain)
	installSchedulingRecord(chain, releaseLease, 900)
	chain.onSubmit = func(c *fakeScheduleChain) { confirmDeployment(c, releaseLease, 5000) }
	result, err := registrar.ReleaseUnstartedLease(context.Background(), releaseLease)
	if err != nil {
		t.Fatal(err)
	}
	if result.Outcome != ReleaseDeploymentConfirmed {
		t.Fatalf("result = %+v", result)
	}
}

func TestReleaseUnstartedLeaseRefusesAMalformedRecord(t *testing.T) {
	chain := &fakeScheduleChain{storage: map[string][]byte{}}
	registrar := newScheduleTestRegistrar(t, chain)
	chain.put(ScheduledLeasesStorageKey(releaseLease), []byte{1, 2, 3})
	if _, err := registrar.ReleaseUnstartedLease(context.Background(), releaseLease); err == nil {
		t.Fatal("a wrong-length record must be a hard error")
	}
}

// The three facts the release path hard-codes, pinned to the runtime source
// (line scans: drift detectors, not Rust parsers).
func TestReleasePathSourceDriftGuard(t *testing.T) {
	root := filepath.Join("..", "..", "..", "blockchain")
	pallet, err := os.ReadFile(filepath.Join(root, "pallets", "scheduling", "src", "lib.rs"))
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(string(pallet), "\n")

	// 1. abandon_unstarted_lease's explicit call index.
	fn := -1
	for i, line := range lines {
		if strings.Contains(line, "pub fn abandon_unstarted_lease(") {
			fn = i
			break
		}
	}
	if fn < 0 {
		t.Fatal("pallet-scheduling has no `pub fn abandon_unstarted_lease(`")
	}
	pattern := regexp.MustCompile(`#\[(?:pallet::)?call_index\((\d+)\)\]`)
	found := false
	for i := fn - 1; i >= fn-6 && i >= 0; i-- {
		if match := pattern.FindStringSubmatch(lines[i]); match != nil {
			found = true
			if match[1] != "1" {
				t.Errorf("abandon_unstarted_lease's call_index is %s, abandonUnstartedLeaseCallIndex = %d", match[1], abandonUnstartedLeaseCallIndex)
			}
			break
		}
	}
	if !found {
		t.Error("abandon_unstarted_lease has no explicit call_index above it")
	}
	if !strings.Contains(strings.Join(lines[fn:fn+4], " "), "lease_id: u64") {
		t.Error("abandon_unstarted_lease no longer takes `lease_id: u64`")
	}

	// 2. SchedulingRecord's field order and widths (the 88-byte layout).
	start := -1
	for i, line := range lines {
		if strings.Contains(line, "pub struct SchedulingRecord<T: Config>") {
			start = i
			break
		}
	}
	if start < 0 {
		t.Fatal("pallet-scheduling has no SchedulingRecord")
	}
	fields := []string{"pub workload_id_hash: [u8; 32]", "pub provider: T::AccountId", "pub cpu: u32", "pub ram: u64", "pub storage: u64", "pub scheduled_at: BlockNumberFor<T>"}
	cursor := start
	for _, field := range fields {
		next := -1
		for i := cursor; i < start+12 && i < len(lines); i++ {
			if strings.Contains(lines[i], field) {
				next = i
				break
			}
		}
		if next < 0 {
			t.Fatalf("SchedulingRecord's field %q is missing or out of order -- scheduledLeaseRecordLen and the offsets must change with it", field)
		}
		cursor = next
	}

	// 3. DeploymentTimeout, in the runtime's parameter_types!.
	runtime, err := os.ReadFile(filepath.Join(root, "runtime", "src", "lib.rs"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(runtime), "pub const DeploymentTimeout: u32 = 4096;") {
		t.Error("the runtime's DeploymentTimeout is no longer 4096 -- update deploymentTimeoutBlocks")
	}
	if deploymentTimeoutBlocks != 4096 {
		t.Errorf("deploymentTimeoutBlocks = %d", deploymentTimeoutBlocks)
	}
}
