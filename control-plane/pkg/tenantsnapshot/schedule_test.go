package tenantsnapshot

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

// fakeBackend keeps snapshots in memory. A snapshot's anchor is its ID as JSON.
type fakeBackend struct {
	n          int
	bad        map[string]bool // anchors that do not verify
	failBack   bool
	failVer    bool
	forgotten  []string
	failForget string
}

func (f *fakeBackend) backend() Backend {
	return Backend{
		Backup: func(ctx context.Context) (string, json.RawMessage, error) {
			if f.failBack {
				return "", nil, errors.New("upload refused")
			}
			f.n++
			id := "s" + string(rune('0'+f.n))
			anchor, _ := json.Marshal(id)
			if f.failVer {
				f.bad[id] = true
			}
			return id, anchor, nil
		},
		Verify: func(ctx context.Context, anchor json.RawMessage) error {
			var id string
			_ = json.Unmarshal(anchor, &id)
			if f.bad[id] {
				return errors.New("does not verify")
			}
			return nil
		},
		Forget: func(ctx context.Context, anchor json.RawMessage) (ErasureReport, error) {
			var id string
			_ = json.Unmarshal(anchor, &id)
			if id == f.failForget {
				return ErasureReport{}, errors.New("node down")
			}
			f.forgotten = append(f.forgotten, id)
			return ErasureReport{KeyErased: true}, nil
		},
	}
}

func newFake() *fakeBackend { return &fakeBackend{bad: map[string]bool{}} }

func opts(t *testing.T, keep int, apply bool) Options {
	dir := t.TempDir()
	return Options{CatalogPath: filepath.Join(dir, "catalog.json"), LockPath: filepath.Join(dir, "run.lock"), KeepLast: keep, Apply: apply}
}

func ids(t *testing.T, path string) []string {
	t.Helper()
	entries, err := LoadCatalog(path)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, e := range entries {
		out = append(out, e.SnapshotID)
	}
	return out
}

func TestRunKeepsTheNewestVerifiedAndPrunesTheRest(t *testing.T) {
	f := newFake()
	o := opts(t, 2, true)
	for i := 0; i < 3; i++ {
		if _, err := Run(context.Background(), o, f.backend()); err != nil {
			t.Fatal(err)
		}
	}
	if got := ids(t, o.CatalogPath); len(got) != 2 || got[0] != "s2" || got[1] != "s3" {
		t.Fatalf("catalog = %v, want [s2 s3] (creation order)", got)
	}
	if len(f.forgotten) != 1 || f.forgotten[0] != "s1" {
		t.Fatalf("forgotten = %v, want [s1]", f.forgotten)
	}
}

func TestNoPruneWhenTheBackupFails(t *testing.T) {
	f := newFake()
	o := opts(t, 1, true)
	if _, err := Run(context.Background(), o, f.backend()); err != nil {
		t.Fatal(err)
	}
	f.failBack = true
	if _, err := Run(context.Background(), o, f.backend()); err == nil {
		t.Fatal("want an error when the backup fails")
	}
	if len(f.forgotten) != 0 || len(ids(t, o.CatalogPath)) != 1 {
		t.Fatalf("a failed backup pruned: forgotten %v, catalog %v", f.forgotten, ids(t, o.CatalogPath))
	}
}

func TestNoPruneWhenTheNewBackupDoesNotVerify(t *testing.T) {
	f := newFake()
	o := opts(t, 1, true)
	if _, err := Run(context.Background(), o, f.backend()); err != nil {
		t.Fatal(err)
	}
	f.failVer = true
	if _, err := Run(context.Background(), o, f.backend()); err == nil {
		t.Fatal("want an error when the new backup does not verify")
	}
	if len(f.forgotten) != 0 {
		t.Fatalf("an unverified backup led to pruning: %v", f.forgotten)
	}
	if got := ids(t, o.CatalogPath); len(got) != 1 {
		t.Fatalf("the unverified backup was catalogued: %v", got)
	}
}

func TestNeverPrunesBelowKeepWhenTooFewVerify(t *testing.T) {
	f := newFake()
	o := opts(t, 3, true)
	for i := 0; i < 3; i++ {
		if _, err := Run(context.Background(), o, f.backend()); err != nil {
			t.Fatal(err)
		}
	}
	f.bad["s1"], f.bad["s2"] = true, true
	res, err := PruneRun(context.Background(), o, f.backend())
	if err != nil {
		t.Fatal(err)
	}
	if res.NoPrune == "" || len(f.forgotten) != 0 {
		t.Fatalf("pruned with only one verified snapshot of three: %+v, forgotten %v", res, f.forgotten)
	}
}

func TestUnverifiedOlderSnapshotsArePrunedWhileKeepIsMet(t *testing.T) {
	f := newFake()
	o := opts(t, 0, true) // build the catalog without pruning
	for i := 0; i < 4; i++ {
		if _, err := Run(context.Background(), o, f.backend()); err != nil {
			t.Fatal(err)
		}
	}
	f.bad["s2"] = true // s4 and s3 verify; s2 does not
	o.KeepLast = 2
	if _, err := PruneRun(context.Background(), o, f.backend()); err != nil {
		t.Fatal(err)
	}
	// s2 does not verify and is never destroyed automatically: it stays, and is
	// reported. s1 is an older verified snapshot beyond keep, so it goes.
	if got := ids(t, o.CatalogPath); len(got) != 3 || got[0] != "s2" || got[1] != "s3" || got[2] != "s4" {
		t.Fatalf("catalog = %v, want [s2 s3 s4]", got)
	}
	for _, id := range f.forgotten {
		if id == "s2" {
			t.Fatal("an unverified snapshot was destroyed automatically")
		}
	}
}

// An unverified snapshot is destroyed only when its ID is named.
func TestUnverifiedSnapshotDestroyedOnlyWhenNamed(t *testing.T) {
	f := newFake()
	o := opts(t, 0, true)
	for i := 0; i < 3; i++ {
		if _, err := Run(context.Background(), o, f.backend()); err != nil {
			t.Fatal(err)
		}
	}
	f.bad["s2"] = true
	o.KeepLast = 1
	res, err := PruneRun(context.Background(), o, f.backend())
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Unverified) != 1 || res.Unverified[0] != "s2" {
		t.Fatalf("unverified = %v, want [s2]", res.Unverified)
	}
	for _, id := range f.forgotten {
		if id == "s2" {
			t.Fatal("s2 was destroyed without being named")
		}
	}
	o.DestroyUnverified = []string{"s2"}
	if _, err := PruneRun(context.Background(), o, f.backend()); err != nil {
		t.Fatal(err)
	}
	found := false
	for _, id := range f.forgotten {
		if id == "s2" {
			found = true
		}
	}
	if !found {
		t.Fatalf("named s2 was not destroyed: forgotten %v", f.forgotten)
	}
}

// The run lock is an flock, so the kernel releases it when the holder dies. A
// real process that takes the lock and exits without releasing it must not block
// the next run.
func TestLockIsReleasedWhenTheHolderDies(t *testing.T) {
	if os.Getenv("TENANTSNAPSHOT_HOLD_LOCK") != "" {
		lock, err := AcquireLock(os.Getenv("TENANTSNAPSHOT_HOLD_LOCK"))
		if err != nil {
			os.Exit(3)
		}
		_ = lock
		os.Exit(0) // die holding the lock, without Release
	}
	path := filepath.Join(t.TempDir(), "run.lock")
	cmd := exec.Command(os.Args[0], "-test.run=TestLockIsReleasedWhenTheHolderDies")
	cmd.Env = append(os.Environ(), "TENANTSNAPSHOT_HOLD_LOCK="+path)
	if err := cmd.Run(); err != nil {
		t.Fatalf("the holder process: %v", err)
	}
	lock, err := AcquireLock(path)
	if err != nil {
		t.Fatalf("after the holder died the lock is still taken: %v", err)
	}
	lock.Release()
}

func TestPruneIsADryRunByDefault(t *testing.T) {
	f := newFake()
	o := opts(t, 1, false)
	for i := 0; i < 3; i++ {
		if _, err := Run(context.Background(), o, f.backend()); err != nil {
			t.Fatal(err)
		}
	}
	if len(f.forgotten) != 0 || len(ids(t, o.CatalogPath)) != 3 {
		t.Fatalf("a dry run destroyed something: forgotten %v, catalog %v", f.forgotten, ids(t, o.CatalogPath))
	}
}

func TestRunWithoutKeepLastNeverPrunes(t *testing.T) {
	f := newFake()
	o := opts(t, 0, true)
	for i := 0; i < 3; i++ {
		if _, err := Run(context.Background(), o, f.backend()); err != nil {
			t.Fatal(err)
		}
	}
	if len(f.forgotten) != 0 {
		t.Fatalf("a run without --keep-last pruned: %v", f.forgotten)
	}
}

func TestSecondRunRefusedWhileTheLockIsHeld(t *testing.T) {
	f := newFake()
	o := opts(t, 1, true)
	lock, err := AcquireLock(o.LockPath)
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Release()
	if _, err := Run(context.Background(), o, f.backend()); !errors.Is(err, ErrRunLocked) {
		t.Fatalf("Run with the lock held = %v, want ErrRunLocked", err)
	}
	if f.n != 0 {
		t.Fatal("a locked run still took a backup")
	}
}

// A crash between the backup and the prune: the new snapshot is catalogued,
// nothing is pruned, and the next run prunes normally.
func TestCrashBetweenBackupAndPruneLosesNothing(t *testing.T) {
	f := newFake()
	o := opts(t, 2, true)
	for i := 0; i < 2; i++ {
		if _, err := Run(context.Background(), o, f.backend()); err != nil {
			t.Fatal(err)
		}
	}
	crash := errors.New("power cut")
	o.Hook = func(stage string) error {
		if stage == "after-backup" {
			return crash
		}
		return nil
	}
	if _, err := Run(context.Background(), o, f.backend()); !errors.Is(err, crash) {
		t.Fatalf("Run = %v, want the simulated crash", err)
	}
	if len(f.forgotten) != 0 {
		t.Fatalf("the crashed run pruned: %v", f.forgotten)
	}
	if got := ids(t, o.CatalogPath); len(got) != 3 {
		t.Fatalf("after the crash the catalog = %v, want the new snapshot added", got)
	}

	o.Hook = nil
	if _, err := Run(context.Background(), o, f.backend()); err != nil {
		t.Fatal(err)
	}
	if got := ids(t, o.CatalogPath); len(got) != 2 {
		t.Fatalf("after the next run the catalog = %v, want 2", got)
	}
}

// A failure in the middle of a prune: the snapshot not yet forgotten stays in
// the catalog with its key, and the next run finishes the job.
func TestPruneFailureMidWayKeepsTheCatalogHonest(t *testing.T) {
	f := newFake()
	o := opts(t, 0, true) // build the catalog without pruning
	for i := 0; i < 4; i++ {
		if _, err := Run(context.Background(), o, f.backend()); err != nil {
			t.Fatal(err)
		}
	}
	// Removed in order newest-first: s3, then s2 (fails), then s1.
	o.KeepLast = 1
	f.failForget = "s2"
	if _, err := PruneRun(context.Background(), o, f.backend()); err == nil {
		t.Fatal("want the forget failure to surface")
	}
	if got := ids(t, o.CatalogPath); len(got) != 3 || got[0] != "s1" || got[1] != "s2" || got[2] != "s4" {
		t.Fatalf("after a failed prune the catalog = %v, want [s1 s2 s4]: s3 gone, s2 and s1 still keyed", got)
	}
	f.failForget = ""
	if _, err := PruneRun(context.Background(), o, f.backend()); err != nil {
		t.Fatal(err)
	}
	if got := ids(t, o.CatalogPath); len(got) != 1 || got[0] != "s4" {
		t.Fatalf("after the retry the catalog = %v, want [s4]", got)
	}
}
