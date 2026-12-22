package blockchainbridge

import (
	"encoding/binary"
	"errors"
	"testing"
)

// groupRecord builds a ScheduledGroup value: consumer, workload hashes, lease ids.
func groupRecord(hashes int, leases []uint64) []byte {
	b := make([]byte, 32) // consumer
	b = append(b, byte(hashes<<2))
	b = append(b, make([]byte, 32*hashes)...)
	b = append(b, byte(len(leases)<<2))
	for _, l := range leases {
		var v [8]byte
		binary.LittleEndian.PutUint64(v[:], l)
		b = append(b, v[:]...)
	}
	return append(b, 0) // deliveries: an empty list, not read here
}

func TestAReplicaGroupDecodesItsLeases(t *testing.T) {
	got, err := decodeScheduledGroupLeases(groupRecord(2, []uint64{7, 9}))
	if err != nil || len(got) != 2 || got[0] != 7 || got[1] != 9 {
		t.Fatalf("leases = %v, %v; want [7 9]", got, err)
	}
}

func TestCompactIntegersDecodeInEveryMode(t *testing.T) {
	cases := []struct {
		in   []byte
		want uint64
		used int
	}{
		{[]byte{0x00}, 0, 1},
		{[]byte{0xfc}, 63, 1},
		{[]byte{0x01, 0x01}, 64, 2},
		{[]byte{0xfd, 0xff}, 16383, 2},
		{[]byte{0x02, 0x00, 0x01, 0x00}, 16384, 4},
		{[]byte{0x03, 0x00, 0x00, 0x00, 0x40}, 1 << 30, 5},
	}
	for _, c := range cases {
		v, used, err := decodeCompactUint(c.in)
		if err != nil || v != c.want || used != c.used {
			t.Fatalf("decodeCompact(% x) = %d, %d, %v; want %d, %d", c.in, v, used, err, c.want, c.used)
		}
	}
}

// A count above the bound is refused before anything is sliced or allocated.
func TestAnOversizedListIsRefused(t *testing.T) {
	b := make([]byte, 32)
	// compact 1000 in four-byte mode: 1000<<2 | 2, little endian
	n := uint32(1000)<<2 | 2
	var c [4]byte
	binary.LittleEndian.PutUint32(c[:], n)
	b = append(b, c[:]...)
	if _, err := decodeScheduledGroupLeases(b); !errors.Is(err, ErrBadGroupRecord) {
		t.Fatalf("err = %v; want ErrBadGroupRecord", err)
	}
}

func TestATruncatedRecordIsAnErrorNotAGuess(t *testing.T) {
	full := groupRecord(1, []uint64{5, 6, 7})
	for cut := 1; cut < len(full)-1; cut++ {
		got, err := decodeScheduledGroupLeases(full[:cut])
		if err == nil && len(got) == 3 {
			t.Fatalf("a record cut at %d decoded all three leases", cut)
		}
	}
	if _, err := decodeScheduledGroupLeases(nil); err == nil {
		t.Fatal("an empty value must be an error")
	}
	if _, _, err := decodeCompactUint([]byte{0x03, 0x00}); err == nil {
		t.Fatal("a truncated big-integer compact must be an error")
	}
}

func TestAScheduledGroupKeyHasTheRightPrefixes(t *testing.T) {
	key := scheduledGroupKey([32]byte{1})
	if len(key) != 2+2*(16+16+16+32) || key[:2] != "0x" {
		t.Fatalf("key %q has the wrong shape", key)
	}
}
