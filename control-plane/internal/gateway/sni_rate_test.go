package gateway

import (
	"testing"
	"time"
)

// New connections are limited per second, per source and in total. A source over its own rate
// is refused without using the total, and the next second starts again.
func TestNewConnectionsAreRateLimitedPerSourceAndInTotal(t *testing.T) {
	l, err := NewSNIListener(SNIConfig{ListenAddr: "127.0.0.1:0", MaxNewPerSecond: 3, MaxNewPerSecondPerSource: 2})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1_800_000_000, 0)
	want := []struct {
		src string
		ok  bool
	}{
		{"192.0.2.1", true},
		{"192.0.2.1", true},
		{"192.0.2.1", false}, // over its own rate
		{"192.0.2.2", true},  // the total is now 3
		{"192.0.2.3", false}, // the total is full
	}
	for i, c := range want {
		if got := l.admitNew(c.src, now); got != c.ok {
			t.Fatalf("attempt %d from %s: admitted=%v, want %v", i+1, c.src, got, c.ok)
		}
	}
	if !l.admitNew("192.0.2.3", now.Add(time.Second)) {
		t.Fatal("the next second did not admit a new connection")
	}
}
