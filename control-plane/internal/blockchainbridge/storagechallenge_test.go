package blockchainbridge

import (
	"encoding/binary"
	"testing"
)

func TestTermsInForce(t *testing.T) {
	terms := func(mark byte, leaves, from uint64) []byte {
		out := binary.LittleEndian.AppendUint64(nil, 1)
		root := [32]byte{mark}
		out = append(out, root[:]...)
		out = binary.LittleEndian.AppendUint64(out, leaves)
		return binary.LittleEndian.AppendUint64(out, from)
	}
	some := func(value []byte) []byte { return append([]byte{1}, value...) }
	record := func(previous, ending []byte) []byte {
		out := terms(2, 20, 10)
		out = append(out, previous...)
		out = append(out, ending...)
		return append(out, make([]byte, 36)...)
	}
	none := []byte{0}
	end := func(window uint64) []byte { return some(binary.LittleEndian.AppendUint64(nil, window)) }
	for _, c := range []struct {
		name   string
		record []byte
		window uint64
		leaves uint64 // 0: nothing in force
	}{
		{"accepted, not yet", record(none, none), 9, 0},
		{"in force", record(none, none), 10, 20},
		{"the terms it replaces", record(some(terms(1, 10, 3)), none), 9, 10},
		{"the new ones", record(some(terms(1, 10, 3)), none), 10, 20},
		{"before both", record(some(terms(1, 10, 3)), none), 2, 0},
		{"ended", record(none, end(12)), 12, 0},
		{"until the end", record(none, end(12)), 11, 20},
	} {
		got, ok, err := termsInForce(c.record, c.window)
		if err != nil || ok != (c.leaves != 0) || got.leaves != c.leaves {
			t.Errorf("%s: %+v %t %v", c.name, got, ok, err)
		}
	}
	if _, _, err := termsInForce(terms(2, 20, 10), 11); err == nil {
		t.Error("a cut record was read")
	}
}
