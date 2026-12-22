package main

import (
	"errors"
	"fmt"
	"testing"
)

func TestExitCodeMapsNotRegisteredToItsOwnCode(t *testing.T) {
	if got := exitCode(nil); got != 0 {
		t.Fatalf("exitCode(nil) = %d, want 0", got)
	}
	if got := exitCode(errNotRegistered); got != exitNotRegistered {
		t.Fatalf("exitCode(errNotRegistered) = %d, want %d", got, exitNotRegistered)
	}
	if got := exitCode(fmt.Errorf("read validator record: %w", errNotRegistered)); got != exitNotRegistered {
		t.Fatalf("wrapped errNotRegistered = %d, want %d", got, exitNotRegistered)
	}
	if got := exitCode(errors.New("read validator record: rpc timeout")); got != 1 {
		t.Fatalf("a transient failure = %d, want 1 (not the not-registered code)", got)
	}
}
