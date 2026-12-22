package main

import (
	"math"
	"testing"
)

// The boundary pairs: the maximum is accepted, one more is refused, and the
// refusal names the flag.
func TestCheckedUintRefusesOneAboveTheMaximum(t *testing.T) {
	for _, tc := range []struct {
		name string
		max  uint64
	}{
		{"--cpu-millicores", math.MaxUint32},
		{"--profile", math.MaxUint8},
		{"--min-reputation-bps", math.MaxUint16},
		{"--max-receives", math.MaxUint32},
	} {
		if v, err := checkedUint(tc.name, tc.max, tc.max); err != nil || v != tc.max {
			t.Fatalf("%s: maximum %d refused: %v", tc.name, tc.max, err)
		}
		if _, err := checkedUint(tc.name, tc.max+1, tc.max); err == nil {
			t.Fatalf("%s: maximum + 1 accepted", tc.name)
		} else if got := err.Error(); len(got) < len(tc.name) || got[:len(tc.name)] != tc.name {
			t.Fatalf("%s: error does not name the flag: %q", tc.name, got)
		}
	}
}

func TestCheckedIntRefusesNegativeAndOverflow(t *testing.T) {
	if _, err := checkedInt("--egress-mbps", -1, 0, math.MaxInt32); err == nil {
		t.Fatal("negative egress accepted")
	}
	if v, err := checkedInt("--egress-mbps", math.MaxInt32, 0, math.MaxInt32); err != nil || v != math.MaxInt32 {
		t.Fatalf("maximum refused: %v", err)
	}
	if _, err := checkedInt("--egress-mbps", math.MaxInt32+1, 0, math.MaxInt32); err == nil {
		t.Fatal("maximum + 1 accepted")
	}
}

func TestAsInt64RefusesValuesAboveInt64(t *testing.T) {
	if v, err := asInt64("--ram-mb", math.MaxInt64); err != nil || v != math.MaxInt64 {
		t.Fatalf("maximum refused: %v", err)
	}
	if _, err := asInt64("--ram-mb", math.MaxInt64+1); err == nil {
		t.Fatal("maximum + 1 accepted (it would wrap negative)")
	}
}
