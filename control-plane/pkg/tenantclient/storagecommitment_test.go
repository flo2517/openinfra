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
			got, ended, err := decodeAccepted(record)
			if err != nil || *got != terms || ended != ending {
				t.Fatalf("previous %v ending %v: %+v %v %v", previous, ending, got, ended, err)
			}
		}
	}
	if _, _, err := decodeAccepted(stored); err == nil {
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

func zeros(bytes int) string { return hex.EncodeToString(make([]byte, bytes)) }
