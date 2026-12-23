package observationbatch

import (
	"bytes"
	"testing"
)

// The segment rule (OW1b): a batch that names a predecessor must start a new segment that
// continues the current one at its last head; a batch that names none must stay in the
// current segment. Anything else is a fork or a break, refused by default.
func TestSegmentAllowedFollowsTheRule(t *testing.T) {
	seg := [16]byte{1}
	other := [16]byte{2}
	last := [32]byte{9}
	wrong := [32]byte{8}
	pred := func(segment [16]byte, head [32]byte) *Predecessor {
		return &Predecessor{Segment: segment, Head: head}
	}
	cases := []struct {
		name    string
		started bool
		s       Segment
		want    bool
	}{
		{"first batch of a stream may name nothing", false, Segment{ID: seg}, true},
		{"first batch may name a predecessor", false, Segment{ID: other, Predecessor: pred(seg, last)}, true},
		{"same segment, no predecessor", true, Segment{ID: seg}, true},
		{"new segment naming the current segment at its last head", true, Segment{ID: other, Predecessor: pred(seg, last)}, true},
		{"new segment naming a head that is not the last", true, Segment{ID: other, Predecessor: pred(seg, wrong)}, false},
		{"new segment naming another segment", true, Segment{ID: other, Predecessor: pred(other, last)}, false},
		{"predecessor naming the segment it is in", true, Segment{ID: seg, Predecessor: pred(seg, last)}, false},
		{"a second segment with no predecessor is a fork", true, Segment{ID: other}, false},
	}
	for _, c := range cases {
		if got := segmentAllowed(c.started, seg, last, c.s); got != c.want {
			t.Errorf("%s: got %v, want %v", c.name, got, c.want)
		}
	}
}

// A predecessor is part of the signed header: the same batch with another predecessor is
// refused by the signature, not only by the chain.
func TestPredecessorIsSignedSoAChangedOneFailsTheSignature(t *testing.T) {
	v, sk, genesis, signer := loadVector(t)
	original := sealedOf(t, v.Batches[2])
	if original.Header.Segment.Predecessor == nil {
		t.Fatal("the vector's continuation batch must name a predecessor")
	}
	moved := original
	p := *original.Header.Segment.Predecessor
	p.Head[0] ^= 0xff
	moved.Header.Segment.Predecessor = &p
	if _, err := Open(sk, genesis, signer, moved); err == nil {
		t.Fatal("a changed predecessor head opened")
	}
	moved = original
	moved.Header.Segment.ID[0] ^= 0xff
	if _, err := Open(sk, genesis, signer, moved); err == nil {
		t.Fatal("a changed segment id opened")
	}
}

// The round trip keeps the segment and its predecessor exactly.
func TestSegmentSurvivesTheSealedRoundTrip(t *testing.T) {
	v, _, _, _ := loadVector(t)
	original := sealedOf(t, v.Batches[2])
	raw, err := MarshalSealed(original)
	if err != nil {
		t.Fatal(err)
	}
	got, err := UnmarshalSealed(raw)
	if err != nil {
		t.Fatal(err)
	}
	if !sameHeader(got.Header, original.Header) {
		t.Fatal("the segment changed in the round trip")
	}
	again, err := MarshalSealed(got)
	if err != nil || !bytes.Equal(again, raw) {
		t.Fatal("re-marshal changed the bytes")
	}
}

// A predecessor flag other than 0 or 1 is refused, and so is a flag 0 with predecessor bytes.
func TestUnmarshalRefusesAnOddPredecessorFlag(t *testing.T) {
	v, _, _, _ := loadVector(t)
	raw, err := MarshalSealed(sealedOf(t, v.Batches[0]))
	if err != nil {
		t.Fatal(err)
	}
	const flagOffset = 4 + 1 + 8 + 1 + 8 + 8 + 16
	bad := append([]byte(nil), raw...)
	bad[flagOffset] = 7
	if _, err := UnmarshalSealed(bad); err == nil {
		t.Fatal("flag 7 was accepted")
	}
	bytesWithStray := append([]byte(nil), raw...)
	bytesWithStray[flagOffset+1] = 1 // predecessor segment byte set while the flag is 0
	if _, err := UnmarshalSealed(bytesWithStray); err == nil {
		t.Fatal("predecessor bytes without a flag were accepted")
	}
}

// The v1 layout is refused: its version byte is 1.
func TestVersionOneIsRefused(t *testing.T) {
	v, _, _, _ := loadVector(t)
	raw, err := MarshalSealed(sealedOf(t, v.Batches[0]))
	if err != nil {
		t.Fatal(err)
	}
	old := append([]byte(nil), raw...)
	old[4] = 1
	if _, err := UnmarshalSealed(old); err == nil {
		t.Fatal("a version 1 object was accepted")
	}
}
