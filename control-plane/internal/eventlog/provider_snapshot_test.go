package eventlog

import (
	"encoding/hex"
	"errors"
	"testing"
)

func TestProviderSnapshotIsDueEvery256Entries(t *testing.T) {
	cases := []struct {
		last, latest uint64
		due          bool
	}{
		{0, 255, false},
		{0, 256, true},
		{256, 511, false},
		{256, 512, true},
	}
	for _, c := range cases {
		if got := ProviderSnapshotDue(c.last, c.latest); got != c.due {
			t.Fatalf("ProviderSnapshotDue(%d, %d) = %v, want %v", c.last, c.latest, got, c.due)
		}
	}
}

func validPayload(covered Entry, anchorSequence uint64) ProviderSnapshotPayload {
	return ProviderSnapshotPayload{
		CoveredSequence: covered.Sequence,
		CoveredEventID:  hex.EncodeToString(covered.EventID[:]),
		AnchorSequence:  anchorSequence,
	}
}

func TestDecodeRejectsMalformedSnapshotPayloads(t *testing.T) {
	good := validPayload(Entry{Sequence: 4, EventID: [32]byte{9}}, 2)
	encoded, err := EncodeProviderSnapshotPayload(good)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := DecodeProviderSnapshotPayload(encoded); err != nil {
		t.Fatalf("the canonical payload must decode: %v", err)
	}
	bad := map[string]string{
		"unknown field":  `{"covered_sequence":4,"covered_event_id":"` + good.CoveredEventID + `","anchor_sequence":2,"extra":1}`,
		"short id":       `{"covered_sequence":4,"covered_event_id":"abcd","anchor_sequence":2}`,
		"not hex id":     `{"covered_sequence":4,"covered_event_id":"` + string(make([]byte, 64)) + `","anchor_sequence":2}`,
		"zero covered":   `{"covered_sequence":0,"covered_event_id":"` + good.CoveredEventID + `","anchor_sequence":0}`,
		"anchor above":   `{"covered_sequence":4,"covered_event_id":"` + good.CoveredEventID + `","anchor_sequence":5}`,
		"trailing value": string(encoded) + `{}`,
	}
	for name, payload := range bad {
		if _, err := DecodeProviderSnapshotPayload([]byte(payload)); !errors.Is(err, ErrSnapshotPayload) {
			t.Fatalf("%s: err = %v, want ErrSnapshotPayload", name, err)
		}
	}
}

// chainForSnapshot builds entries 1 (anchored), 2 and a snapshot at 3 that
// covers 2 and reuses 1's anchor.
func chainForSnapshot() (anchored, covered, snapshot Entry) {
	anchor := &ChainAnchor{LeaseID: 7, BlockHash: [32]byte{5}}
	anchored = Entry{SubjectType: SubjectProviderAttested, SubjectID: []byte("p:w"), Sequence: 1, EventType: "RUNNING", ChainAnchor: anchor}
	anchored.EventID = [32]byte{1}
	covered = Entry{SubjectType: SubjectProviderAttested, SubjectID: []byte("p:w"), Sequence: 2, EventType: "RUNNING", PrevEventHash: anchored.EventID}
	covered.EventID = [32]byte{2}
	snapshot = Entry{SubjectType: SubjectProviderAttested, SubjectID: []byte("p:w"), Sequence: 3, EventType: "SNAPSHOT", PrevEventHash: covered.EventID, ChainAnchor: anchor}
	snapshot.EventID = [32]byte{3}
	return anchored, covered, snapshot
}

func TestCheckProviderSnapshotAcceptsTheMatchingEntries(t *testing.T) {
	anchored, covered, snapshot := chainForSnapshot()
	if err := CheckProviderSnapshot(snapshot, validPayload(covered, anchored.Sequence), covered, anchored); err != nil {
		t.Fatalf("a matching snapshot must pass: %v", err)
	}
}

func TestCheckProviderSnapshotRefusesEveryMismatch(t *testing.T) {
	anchored, covered, snapshot := chainForSnapshot()
	cases := map[string]func() (Entry, ProviderSnapshotPayload, Entry, Entry){
		"wrong covered id": func() (Entry, ProviderSnapshotPayload, Entry, Entry) {
			p := validPayload(covered, anchored.Sequence)
			p.CoveredEventID = hex.EncodeToString(make([]byte, 32))
			return snapshot, p, covered, anchored
		},
		"wrong covered sequence": func() (Entry, ProviderSnapshotPayload, Entry, Entry) {
			p := validPayload(covered, anchored.Sequence)
			p.CoveredSequence = 1
			return snapshot, p, covered, anchored
		},
		"snapshot not after covered": func() (Entry, ProviderSnapshotPayload, Entry, Entry) {
			s := snapshot
			s.Sequence = 5
			return s, validPayload(covered, anchored.Sequence), covered, anchored
		},
		"not chained from covered": func() (Entry, ProviderSnapshotPayload, Entry, Entry) {
			s := snapshot
			s.PrevEventHash = [32]byte{42}
			return s, validPayload(covered, anchored.Sequence), covered, anchored
		},
		"anchor differs": func() (Entry, ProviderSnapshotPayload, Entry, Entry) {
			s := snapshot
			s.ChainAnchor = &ChainAnchor{LeaseID: 8, BlockHash: [32]byte{5}}
			return s, validPayload(covered, anchored.Sequence), covered, anchored
		},
		"no anchor on snapshot": func() (Entry, ProviderSnapshotPayload, Entry, Entry) {
			s := snapshot
			s.ChainAnchor = nil
			return s, validPayload(covered, anchored.Sequence), covered, anchored
		},
		"anchor entry above covered": func() (Entry, ProviderSnapshotPayload, Entry, Entry) {
			p := validPayload(covered, 3)
			return snapshot, p, covered, snapshot
		},
	}
	for name, build := range cases {
		s, p, c, a := build()
		if err := CheckProviderSnapshot(s, p, c, a); !errors.Is(err, ErrSnapshotCheck) {
			t.Fatalf("%s: err = %v, want ErrSnapshotCheck", name, err)
		}
	}
}

func TestVerifyProviderSnapshotsReadsTheExportedChain(t *testing.T) {
	anchored, covered, snapshot := chainForSnapshot()
	payload, err := EncodeProviderSnapshotPayload(validPayload(covered, anchored.Sequence))
	if err != nil {
		t.Fatal(err)
	}
	snapshot.Payload = payload
	if err := VerifyProviderSnapshots([]Entry{anchored, covered, snapshot}); err != nil {
		t.Fatalf("a complete export with a matching snapshot must verify: %v", err)
	}
	if err := VerifyProviderSnapshots([]Entry{anchored, snapshot}); !errors.Is(err, ErrSnapshotCheck) {
		t.Fatalf("a snapshot whose covered entry is missing must be refused, got %v", err)
	}
}

func TestSnapshotPolicyDefaultMatchesProviderSnapshotDue(t *testing.T) {
	policy := DefaultSnapshotPolicy()
	if policy.Interval != ProviderSnapshotInterval {
		t.Fatalf("default interval = %d, want %d", policy.Interval, ProviderSnapshotInterval)
	}
	for _, c := range []struct{ last, latest uint64 }{{0, 0}, {0, 255}, {0, 256}, {256, 511}, {256, 512}, {10, 5}} {
		if got, want := policy.Due(c.last, c.latest), ProviderSnapshotDue(c.last, c.latest); got != want {
			t.Fatalf("Due(%d, %d) = %v, ProviderSnapshotDue = %v", c.last, c.latest, got, want)
		}
	}
}

func TestSnapshotPolicyCustomIntervalAndBounds(t *testing.T) {
	policy, err := NewSnapshotPolicy(10)
	if err != nil {
		t.Fatalf("NewSnapshotPolicy(10): %v", err)
	}
	if policy.Due(0, 9) || !policy.Due(0, 10) || policy.Due(10, 19) || !policy.Due(10, 20) {
		t.Fatalf("interval 10 must be due exactly every 10 entries")
	}
	if _, err := NewSnapshotPolicy(0); !errors.Is(err, ErrSnapshotInterval) {
		t.Fatalf("NewSnapshotPolicy(0) error = %v, want ErrSnapshotInterval", err)
	}
	const maxSeq = ^uint64(0)
	if policy.Due(maxSeq-5, maxSeq) {
		t.Fatalf("a near-maximum sequence must not wrap into a due snapshot")
	}
}
