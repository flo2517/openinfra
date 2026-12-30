package gateway

import (
	"net"
	"os"
	"path/filepath"
	"testing"
)

// A withdrawn name is refused at once, and its live connections close with it.
func TestATakenDownNameIsRefusedAndItsConnectionsCloseAtOnce(t *testing.T) {
	l, err := NewSNIListener(SNIConfig{ListenAddr: "127.0.0.1:0"})
	if err != nil {
		t.Fatal(err)
	}
	l.routes["shop.example"] = &sniRoute{gw: &Gateway{}, conns: map[*sniConn]struct{}{}}
	client, peer := net.Pipe()
	defer peer.Close()
	sc := &sniConn{src: "192.0.2.1", rt: l.routes["shop.example"], client: client}
	l.routes["shop.example"].conns[sc] = struct{}{}
	l.live++
	l.liveBySrc["192.0.2.1"]++

	if closed := l.SetTakeDown([]string{"shop.example"}); closed != 1 {
		t.Fatalf("closed %d connections, want 1", closed)
	}
	if _, err := peer.Write([]byte("x")); err == nil {
		t.Fatal("the connection of a taken-down name is still open")
	}
	if _, _, ok := l.admitRoute("shop.example", "192.0.2.2", nil); ok {
		t.Fatal("a taken-down name was admitted")
	}
	if err := l.SetRoute("shop.example", &Gateway{fromNew: true}); err != ErrNameDenied {
		t.Fatalf("SetRoute on a taken-down name: %v, want ErrNameDenied", err)
	}
}

// The list is read again each time: a name taken off it may be routed again. A bad line
// refuses the whole read, so a typo takes nothing down silently.
func TestTheTakeDownListIsReadAgainAndABadLineRefusesTheRead(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "takedown.txt")
	if err := os.WriteFile(path, []byte("# list of names\nshop.example # a comment\n\nblog.example\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	names, err := ReadTakeDown(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(names) != 2 || names[0] != "shop.example" || names[1] != "blog.example" {
		t.Fatalf("read %v, want the two names", names)
	}
	if err := os.WriteFile(path, []byte("shop.example\nBad_Name\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadTakeDown(path); err == nil {
		t.Fatal("a line that is not a host name was read")
	}

	l, err := NewSNIListener(SNIConfig{ListenAddr: "127.0.0.1:0"})
	if err != nil {
		t.Fatal(err)
	}
	l.SetTakeDown([]string{"shop.example"})
	l.SetTakeDown(nil)
	if err := l.SetRoute("shop.example", &Gateway{fromNew: true}); err != nil {
		t.Fatalf("a name that came off the list cannot be routed again: %v", err)
	}
}
