package gateway

import (
	"net"
	"testing"
)

// A /48 holds at most MaxHellosPerWide unfinished hellos, whatever its /64s: a newcomer of the same /48
// evicts the oldest hello of that /48, and another /48 is not affected.
func TestHellosPerWidePrefixAreBounded(t *testing.T) {
	l, err := NewSNIListener(SNIConfig{Enabled: true, ListenAddr: "127.0.0.1:0", MaxHellos: 128, MaxHellosPerSource: 4, MaxHellosPerWide: 3})
	if err != nil {
		t.Fatal(err)
	}
	var slots []*helloSlot
	for _, src := range []string{"2001:db8:1:1::/64", "2001:db8:1:2::/64", "2001:db8:1:3::/64", "2001:db8:1:4::/64"} {
		a, b := net.Pipe()
		defer a.Close()
		defer b.Close()
		s, _ := l.admitHello(src, a)
		slots = append(slots, s)
	}
	l.mu.Lock()
	wide := l.hellosByWide[wideKey("2001:db8:1:1::/64")]
	first := slots[0].done
	l.mu.Unlock()
	if wide != 3 {
		t.Fatalf("the /48 holds %d hellos, want at most 3", wide)
	}
	if !first {
		t.Fatal("the newcomer did not evict the oldest hello of its /48")
	}
	other, b := net.Pipe()
	defer other.Close()
	defer b.Close()
	s, _ := l.admitHello("2001:db8:2:1::/64", other)
	l.mu.Lock()
	kept := !s.done && l.hellosByWide[wideKey("2001:db8:2:1::/64")] == 1
	l.mu.Unlock()
	if !kept {
		t.Fatal("a hello of another /48 was evicted by a full /48")
	}
}
