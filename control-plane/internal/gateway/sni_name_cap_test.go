package gateway

import (
	"net"
	"testing"
)

// One name takes no more than MaxConnsPerName live connections, whatever the sources, so the
// rest of the listener's connections stay free for other names.
func TestOneNameCannotTakeEveryConnectionOfTheListener(t *testing.T) {
	l, err := NewSNIListener(SNIConfig{ListenAddr: "127.0.0.1:0", MaxConns: 256, MaxConnsPerSource: 256, MaxConnsPerName: 2})
	if err != nil {
		t.Fatal(err)
	}
	l.routes["shop.example"] = &sniRoute{gw: &Gateway{}, conns: map[*sniConn]struct{}{}}
	var client net.Conn
	for i, src := range []string{"192.0.2.1", "192.0.2.2"} {
		if _, _, ok := l.admitRoute("shop.example", src, client); !ok {
			t.Fatalf("connection %d of the name was refused below its cap", i+1)
		}
	}
	if _, _, ok := l.admitRoute("shop.example", "192.0.2.3", client); ok {
		t.Fatal("a third connection to one name was admitted past its cap of two")
	}
	// Another name is not held back by the first one's cap.
	l.routes["blog.example"] = &sniRoute{gw: &Gateway{}, conns: map[*sniConn]struct{}{}}
	if _, _, ok := l.admitRoute("blog.example", "192.0.2.3", client); !ok {
		t.Fatal("another name was refused because the first one is at its cap")
	}
}
