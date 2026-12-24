package portalindex

import (
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"testing"

	"github.com/openinfra/network/internal/eventlog"
)

type testSigner struct {
	public  ed25519.PublicKey
	private ed25519.PrivateKey
}

func newTestSigner(t *testing.T) testSigner {
	t.Helper()
	public, private, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	return testSigner{public: public, private: private}
}

func (s testSigner) PublicKey() [32]byte {
	var key [32]byte
	copy(key[:], s.public)
	return key
}

func (s testSigner) Sign(payload []byte) [64]byte {
	var signature [64]byte
	copy(signature[:], ed25519.Sign(s.private, payload))
	return signature
}

const workloadID = "workload-1"

// chain builds a signed, hash-chained log from (eventType, payload, anchor)
// triples, mirroring how workloadapi appends events.
type step struct {
	eventType string
	payload   []byte
	anchor    *eventlog.ChainAnchor
}

func chain(signer eventlog.Signer, steps ...step) []eventlog.Entry {
	var entries []eventlog.Entry
	prev := eventlog.ZeroHash
	for i, s := range steps {
		entry := eventlog.Sign(signer, eventlog.SubjectWorkloadLifecycle, []byte(workloadID),
			uint64(i+1), prev, s.eventType, s.payload, s.anchor)
		entries = append(entries, entry)
		prev = entry.EventID
	}
	return entries
}

func lifecycle() []step {
	anchor := &eventlog.ChainAnchor{LeaseID: 7, BlockHash: [32]byte{7}}
	return []step{
		{eventType: "SCHEDULING"},
		{eventType: "LEASE_PENDING", payload: []byte("provider-1")},
		{eventType: "LEASED", anchor: anchor},
		{eventType: "DEPLOYING"},
		{eventType: "RUNNING", payload: []byte("container-abc"), anchor: anchor},
	}
}

func trusted(signer testSigner) [][32]byte {
	return [][32]byte{signer.PublicKey()}
}

func TestProjectFoldsLifecycleToCurrentState(t *testing.T) {
	signer := newTestSigner(t)
	entries := chain(signer, lifecycle()...)

	view, err := Project(entries, trusted(signer))
	if err != nil {
		t.Fatalf("Project: %v", err)
	}
	if view.State != "RUNNING" || view.ProviderID != "provider-1" || view.ContainerID != "container-abc" {
		t.Fatalf("unexpected view: %+v", view)
	}
	if view.LeaseID != 7 {
		t.Fatalf("lease id = %d, want 7", view.LeaseID)
	}
	if view.LastSequence != 5 || view.LastEventID != entries[4].EventID {
		t.Fatalf("view does not point at the last event: %+v", view)
	}
}

func TestProjectFailedRecordsOnlyTheCode(t *testing.T) {
	signer := newTestSigner(t)
	entries := chain(signer,
		step{eventType: "SCHEDULING"},
		step{eventType: "RETRY:NO_CAPACITY", payload: []byte("try later")},
		step{eventType: "FAILED", payload: []byte("NO_CAPACITY: no provider had room")},
	)

	view, err := Project(entries, trusted(signer))
	if err != nil {
		t.Fatalf("Project: %v", err)
	}
	if view.State != "FAILED" || view.ErrorCode != "NO_CAPACITY" || view.RetryCode != "NO_CAPACITY" {
		t.Fatalf("unexpected view: %+v", view)
	}
}

// A workload reported failed that runs again has no error left.
func TestProjectClearsTheErrorOnceItRunsAgain(t *testing.T) {
	signer := newTestSigner(t)
	for _, again := range []string{"RUNNING", "DEPLOYING"} {
		view, err := Project(chain(signer,
			step{eventType: "FAILED", payload: []byte("AGENT_REPORTED_LOST")},
			step{eventType: again},
		), trusted(signer))
		if err != nil {
			t.Fatalf("Project: %v", err)
		}
		if view.State != again || view.ErrorCode != "" {
			t.Fatalf("unexpected view: %+v", view)
		}
	}
}

func TestRetryDoesNotChangeState(t *testing.T) {
	signer := newTestSigner(t)
	entries := chain(signer,
		step{eventType: "DEPLOYING"},
		step{eventType: "RETRY:AGENT_TIMEOUT", payload: []byte("timeout")},
	)

	view, err := Project(entries, trusted(signer))
	if err != nil {
		t.Fatalf("Project: %v", err)
	}
	if view.State != "DEPLOYING" {
		t.Fatalf("retry changed state to %q", view.State)
	}
}

func TestSnapshotResetsStateToItsSubject(t *testing.T) {
	signer := newTestSigner(t)
	snapshot, err := json.Marshal(map[string]string{
		"workload_id": workloadID,
		"state":       "STOPPED",
		"provider_id": "provider-1",
		"lease_id":    "7",
	})
	if err != nil {
		t.Fatal(err)
	}
	entries := chain(signer,
		append(lifecycle(), step{eventType: "STOPPED"}, step{eventType: "SNAPSHOT", payload: snapshot})...,
	)

	view, err := Project(entries, trusted(signer))
	if err != nil {
		t.Fatalf("Project: %v", err)
	}
	if view.State != "STOPPED" || view.LeaseID != 7 || view.ProviderID != "provider-1" {
		t.Fatalf("unexpected view after snapshot: %+v", view)
	}
}

func TestSnapshotForAnotherWorkloadIsRejected(t *testing.T) {
	signer := newTestSigner(t)
	snapshot := []byte(`{"workload_id":"workload-2","state":"STOPPED"}`)
	entries := chain(signer, step{eventType: "SCHEDULING"}, step{eventType: "SNAPSHOT", payload: snapshot})

	_, err := Project(entries, trusted(signer))
	if !errors.Is(err, ErrSnapshotMismatch) {
		t.Fatalf("err = %v, want ErrSnapshotMismatch", err)
	}
}

func TestTwoObserversAgreeOnTheSameLog(t *testing.T) {
	signer := newTestSigner(t)
	entries := chain(signer, lifecycle()...)

	first, err := Project(entries, trusted(signer))
	if err != nil {
		t.Fatal(err)
	}
	second, err := Project(append([]eventlog.Entry(nil), entries...), trusted(signer))
	if err != nil {
		t.Fatal(err)
	}
	if first.Fingerprint() != second.Fingerprint() {
		t.Fatalf("observers disagree:\n%s\n%s", first.Fingerprint(), second.Fingerprint())
	}
}

func TestUnsignedOrTamperedEventIsRejected(t *testing.T) {
	signer := newTestSigner(t)
	entries := chain(signer, lifecycle()...)
	entries[1].Payload = []byte("provider-evil")

	_, err := Project(entries, trusted(signer))
	if err == nil {
		t.Fatal("tampered payload was accepted")
	}
}

func TestEventFromUntrustedKeyIsRejected(t *testing.T) {
	signer := newTestSigner(t)
	intruder := newTestSigner(t)
	entries := chain(intruder, lifecycle()...)

	_, err := Project(entries, trusted(signer))
	if !errors.Is(err, ErrUntrustedSigner) {
		t.Fatalf("err = %v, want ErrUntrustedSigner", err)
	}
}

func TestEmptyTrustedSetRejectsEverything(t *testing.T) {
	signer := newTestSigner(t)
	entries := chain(signer, step{eventType: "SCHEDULING"})

	_, err := Project(entries, nil)
	if !errors.Is(err, ErrUntrustedSigner) {
		t.Fatalf("err = %v, want ErrUntrustedSigner", err)
	}
}

func TestUnknownEventTypeIsRejectedNotIgnored(t *testing.T) {
	signer := newTestSigner(t)
	entries := chain(signer, step{eventType: "SCHEDULING"}, step{eventType: "MIGRATED"})

	_, err := Project(entries, trusted(signer))
	if !errors.Is(err, ErrUnknownEventType) {
		t.Fatalf("err = %v, want ErrUnknownEventType", err)
	}
}

func TestEmptyLogIsRejected(t *testing.T) {
	if _, err := Project(nil, nil); !errors.Is(err, ErrEmptyLog) {
		t.Fatalf("err = %v, want ErrEmptyLog", err)
	}
}

func TestMixedSubjectsAreRejected(t *testing.T) {
	signer := newTestSigner(t)
	entries := chain(signer, step{eventType: "SCHEDULING"})
	other := eventlog.Sign(signer, eventlog.SubjectWorkloadLifecycle, []byte("workload-2"),
		1, eventlog.ZeroHash, "SCHEDULING", nil, nil)

	_, err := Project([]eventlog.Entry{entries[0], other}, trusted(signer))
	if !errors.Is(err, ErrMixedSubjects) {
		t.Fatalf("err = %v, want ErrMixedSubjects", err)
	}
}

func TestBrokenHashChainIsRejected(t *testing.T) {
	signer := newTestSigner(t)
	entries := chain(signer, lifecycle()...)
	// Drop the middle event: sequence and prev-hash no longer line up.
	gapped := []eventlog.Entry{entries[0], entries[1], entries[3], entries[4]}

	if _, err := Project(gapped, trusted(signer)); err == nil {
		t.Fatal("gapped log was accepted")
	}
}

// NL9: a busy wait is written to the log by the Control Plane (BUSY_WAIT:REGISTRAR).
// The Portal reads its log through DecodeLog and Project, so this test writes a log
// with the wait in it, reads it back through that reader, and checks the view.
// A type the Portal does not know must still be refused with a clear error.
func TestBusyWaitIsReadThroughTheLogReader(t *testing.T) {
	signer := newTestSigner(t)
	entries := chain(signer,
		append(lifecycle(),
			step{eventType: "BUSY_WAIT:REGISTRAR", payload: []byte("the provider account already has submissions waiting; retry later")},
			step{eventType: "BUSY_WAIT:REGISTRAR", payload: []byte("again")},
		)...,
	)
	data, err := EncodeLog(entries)
	if err != nil {
		t.Fatalf("EncodeLog: %v", err)
	}
	read, err := DecodeLog(data)
	if err != nil {
		t.Fatalf("DecodeLog: %v", err)
	}
	view, err := Project(read, trusted(signer))
	if err != nil {
		t.Fatalf("Project over a log with busy waits: %v", err)
	}
	if view.State != "RUNNING" || view.ContainerID != "container-abc" || view.LeaseID != 7 {
		t.Fatalf("a busy wait changed the view: %+v", view)
	}
	if view.LastSequence != uint64(len(entries)) {
		t.Fatalf("the view stops at sequence %d, want %d", view.LastSequence, len(entries))
	}
}

func TestAnUnknownEventTypeStillFailsClearlyThroughTheLogReader(t *testing.T) {
	signer := newTestSigner(t)
	entries := chain(signer,
		append(lifecycle(), step{eventType: "BUSY_WAITX:REGISTRAR"})...,
	)
	data, err := EncodeLog(entries)
	if err != nil {
		t.Fatalf("EncodeLog: %v", err)
	}
	read, err := DecodeLog(data)
	if err != nil {
		t.Fatalf("DecodeLog: %v", err)
	}
	_, err = Project(read, trusted(signer))
	if !errors.Is(err, ErrUnknownEventType) {
		t.Fatalf("Project = %v, want ErrUnknownEventType: an unknown type must fail, not be skipped", err)
	}
}
