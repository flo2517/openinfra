package tenantclient

import (
	"encoding/binary"
	"encoding/hex"
	"testing"
)

func TestACommitmentCallAndItsRecords(t *testing.T) {
	terms := CommitmentTerms{Sequence: 2, Root: [32]byte{9}, Leaves: 300}
	call := EncodeProposeCommitmentCall([32]byte{7}, terms)
	want := "1702" + "07" + zeros(31) + "0200000000000000" + "09" + zeros(31) + "2c01000000000000"
	if got := hex.EncodeToString(call); got != want {
		t.Fatalf("call %s, want %s", got, want)
	}

	// The end of the call is the start of both records.
	stored := call[34:]
	for _, previous := range []bool{false, true} {
		for _, ending := range []bool{false, true} {
			record := binary.LittleEndian.AppendUint64(append([]byte{}, stored...), 5)
			if previous {
				record = append(append(record, 1), make([]byte, acceptedTermsBytes)...)
			} else {
				record = append(record, 0)
			}
			if ending {
				record = binary.LittleEndian.AppendUint64(append(record, 1), 6)
			} else {
				record = append(record, 0)
			}
			got, endsAt, ended, err := decodeAccepted(record)
			want := uint64(0)
			if ending {
				want = 6
			}
			if err != nil || *got != terms || ended != ending || endsAt != want {
				t.Fatalf("previous %v ending %v: %+v %v %v %v", previous, ending, got, endsAt, ended, err)
			}
		}
	}
	if _, _, _, err := decodeAccepted(stored); err == nil {
		t.Fatal("a short record decoded")
	}

	for _, c := range []struct {
		state CommitmentState
		next  uint64
	}{
		{CommitmentState{}, 1},
		{CommitmentState{Proposed: &terms}, 2},
		{CommitmentState{Accepted: &terms, Proposed: &terms}, 3},
	} {
		if got := c.state.NextSequence(); got != c.next {
			t.Fatalf("next sequence %d, want %d", got, c.next)
		}
	}
}

func TestProposedTermsAreToldFromTheOnesTheyReplace(t *testing.T) {
	old := CommitmentTerms{Sequence: 1, Root: [32]byte{1}, Leaves: 10}
	ours := CommitmentTerms{Sequence: 1, Root: [32]byte{2}, Leaves: 20}
	theirs := CommitmentTerms{Sequence: 1, Root: [32]byte{3}, Leaves: 30}
	for _, c := range []struct {
		state CommitmentState
		shown bool
		fails bool
	}{
		{state: CommitmentState{}},
		{state: CommitmentState{Proposed: &old}},
		{state: CommitmentState{Proposed: &ours}, shown: true},
		{state: CommitmentState{Accepted: &ours}, shown: true},
		{state: CommitmentState{Proposed: &theirs}, fails: true},
		// The earlier proposal was accepted before ours arrived.
		{state: CommitmentState{Accepted: &old}, fails: true},
	} {
		shown, err := c.state.shows(ours, &old)
		if shown != c.shown || (err != nil) != c.fails {
			t.Fatalf("%+v: %v %v", c.state, shown, err)
		}
	}

	for _, c := range []struct {
		state    CommitmentState
		replaced *CommitmentTerms
	}{
		{CommitmentState{}, nil},
		{CommitmentState{Accepted: &ours, Proposed: &ours}, nil},
		{CommitmentState{Accepted: &old}, &old},
		{CommitmentState{Accepted: &old, Ending: true}, nil},
		{CommitmentState{Accepted: &ours, Proposed: &theirs}, &theirs},
	} {
		if got := c.state.Replaced(ours.Root, ours.Leaves); got != c.replaced {
			t.Fatalf("%+v: replaces %+v", c.state, got)
		}
	}
}

func zeros(bytes int) string { return hex.EncodeToString(make([]byte, bytes)) }
