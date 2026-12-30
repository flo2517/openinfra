package gateway

import (
	"fmt"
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

// Many /64s of one /48 share one rate and one cap on live connections, so one customer line cannot
// fill the listener.
func TestOneWidePrefixHasOneRateAndOneCap(t *testing.T) {
	l, err := NewSNIListener(SNIConfig{ListenAddr: "127.0.0.1:0", MaxNewPerSecondPerWidePrefix: 2, MaxConnsPerWidePrefix: 2})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1_800_000_000, 0)
	src := func(s string) string { return sourceKey("[" + s + "]:1") }
	for i, c := range []struct {
		src string
		ok  bool
	}{
		{src("2001:db8:1:1::1"), true},
		{src("2001:db8:1:2::1"), true},
		{src("2001:db8:1:3::1"), false}, // the third /64 of the same /48
		{src("2001:db8:2:1::1"), true},
	} {
		if got := l.admitNew(c.src, now); got != c.ok {
			t.Fatalf("attempt %d from %s: admitted=%v, want %v", i+1, c.src, got, c.ok)
		}
	}

	if err := l.SetRoute("shop.example.test", &Gateway{fromNew: true}); err != nil {
		t.Fatal(err)
	}
	first, _, ok := l.admitRoute("shop.example.test", src("2001:db8:1:1::1"), nil)
	if !ok {
		t.Fatal("the first connection was refused")
	}
	if _, _, ok := l.admitRoute("shop.example.test", src("2001:db8:1:2::1"), nil); !ok {
		t.Fatal("the second connection was refused")
	}
	if _, _, ok := l.admitRoute("shop.example.test", src("2001:db8:1:3::1"), nil); ok {
		t.Fatal("a third connection of the same /48 was admitted")
	}
	l.release(first)
	if _, _, ok := l.admitRoute("shop.example.test", src("2001:db8:1:3::1"), nil); !ok {
		t.Fatal("a released place was not given back")
	}
}

// A few sources at their own rate do not use up the total: another source is still admitted.
func TestAFewSourcesDoNotShutTheOthersOut(t *testing.T) {
	l, err := NewSNIListener(SNIConfig{ListenAddr: "127.0.0.1:0"})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1_800_000_000, 0)
	for i := 0; i < 20; i++ {
		for n := 0; n < 100; n++ {
			l.admitNew(fmt.Sprintf("192.0.2.%d", i), now)
		}
	}
	if !l.admitNew("198.51.100.1", now) {
		t.Fatal("twenty sources at their own rate shut another one out")
	}
}
