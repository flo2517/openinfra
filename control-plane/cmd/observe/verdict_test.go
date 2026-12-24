package main

import (
	"testing"

	"github.com/openinfra/network/internal/attestobserve"
)

// Only "verified" exits with 0.
func TestEachVerdictHasItsOwnExit(t *testing.T) {
	for verdict, want := range map[string]error{
		attestobserve.VerdictVerified:     nil,
		attestobserve.VerdictNeverStarted: errNeverStarted,
		attestobserve.VerdictNotVerified:  errNotVerified,
		"":                                errNotVerified,
	} {
		if got := verdictError(verdict); got != want {
			t.Fatalf("%q: got %v, want %v", verdict, got, want)
		}
	}
}
