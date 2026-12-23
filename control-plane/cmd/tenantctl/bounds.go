package main

import (
	"fmt"
	"math"
)

// checkedUint returns value as a uint64 limited to max, or an error that names
// the flag. Conversions to a narrower type go through it, so an out-of-range
// value is refused instead of being truncated into a different signed value.
func checkedUint(name string, value, max uint64) (uint64, error) {
	if value > max {
		return 0, fmt.Errorf("%s must be at most %d", name, max)
	}
	return value, nil
}

// checkedInt returns value limited to [min, max], refusing negatives when min
// is 0, or an error that names the flag.
func checkedInt(name string, value, min, max int64) (int64, error) {
	if value < min || value > max {
		return 0, fmt.Errorf("%s must be between %d and %d", name, min, max)
	}
	return value, nil
}

// asInt64 converts a uint64 to int64 only when it fits, naming the flag.
func asInt64(name string, value uint64) (int64, error) {
	if value > math.MaxInt64 {
		return 0, fmt.Errorf("%s must be at most %d", name, int64(math.MaxInt64))
	}
	return int64(value), nil
}
