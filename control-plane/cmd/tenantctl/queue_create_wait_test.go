package main

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	"github.com/openinfra/network/internal/queueregistry"
)

// withFinalRead replaces the finalized read for one test.
func withFinalRead(t *testing.T, read func(n int) (queueregistry.Record, error)) *int {
	t.Helper()
	calls := 0
	old := queueFinalRead
	queueFinalRead = func(string, bool, [32]byte, []byte) (queueregistry.Record, error) {
		calls++
		return read(calls)
	}
	t.Cleanup(func() { queueFinalRead = old })
	return &calls
}

// The queue is found on a later read: the wait returns, and says it is final.
func TestQueueCreateWaitFindsTheQueueOnALaterRead(t *testing.T) {
	calls := withFinalRead(t, func(n int) (queueregistry.Record, error) {
		if n < 2 {
			return queueregistry.Record{}, nil
		}
		return queueregistry.Record{Found: true}, nil
	})
	var out bytes.Buffer
	if err := waitQueueFinal(&out, "http://x", false, [32]byte{}, []byte("q"), 10, []byte{1}, "ext"); err != nil {
		t.Fatalf("the queue was found but the wait failed: %v", err)
	}
	if *calls < 2 {
		t.Fatalf("the wait returned on its first read, which did not find the queue")
	}
	if !strings.Contains(out.String(), "finalized") {
		t.Fatalf("no finalized line: %q", out.String())
	}
}

// Timeout: the error names the queue and the nonce, and says not to create again.
func TestQueueCreateWaitTimeoutNamesTheIds(t *testing.T) {
	withFinalRead(t, func(int) (queueregistry.Record, error) { return queueregistry.Record{}, nil })
	var out bytes.Buffer
	err := waitQueueFinal(&out, "http://x", false, [32]byte{}, []byte{0xab}, 0, []byte{0xcd}, "ext-1")
	if err == nil {
		t.Fatal("a queue that never finalizes was reported as final")
	}
	for _, want := range []string{"ab", "cd", "ext-1", "Do not run create again"} {
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("timeout message lacks %q: %v", want, err)
		}
	}
	if strings.Contains(err.Error(), "last read failed") {
		t.Fatalf("a timeout without a read error named one: %v", err)
	}
}

// A node that fails: the timeout names the last read error, so an unreachable node is not taken for a queue that is
// not final yet.
func TestQueueCreateWaitNamesTheLastReadError(t *testing.T) {
	withFinalRead(t, func(int) (queueregistry.Record, error) {
		return queueregistry.Record{}, errors.New("connection refused")
	})
	var out bytes.Buffer
	err := waitQueueFinal(&out, "http://x", false, [32]byte{}, []byte{0xab}, 0, []byte{0xcd}, "ext-1")
	if err == nil || !strings.Contains(err.Error(), "connection refused") || !strings.Contains(err.Error(), "last read failed") {
		t.Fatalf("the failing node's error is not in the message: %v", err)
	}
}
