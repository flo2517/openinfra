package ingressrelay

import (
	"net"
	"os"
	"path/filepath"
	"testing"
)

// AW12: the Agent's directory is 0710 with the relay's group, so the relay accepts it; a directory
// the group can read or write, or others can reach, is refused.
func TestTheAgentsSocketDirectoryModeDecidesTheConnect(t *testing.T) {
	cases := []struct {
		mode os.FileMode
		ok   bool
	}{
		{0o710, true},
		{0o750, false},
		{0o700, true},
		{0o770, false},
		{0o755, false},
		{0o701, false},
	}
	for _, c := range cases {
		dir := filepath.Join(t.TempDir(), "agent")
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(dir, c.mode); err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(dir, "relay.sock")
		ln, err := net.Listen("unix", path)
		if err != nil {
			t.Fatal(err)
		}
		conn, err := ConnectAgent(path, uint32(os.Getuid()))
		if c.ok && err != nil {
			t.Errorf("mode %o: refused: %v", c.mode, err)
		}
		if !c.ok && err == nil {
			t.Errorf("mode %o: accepted", c.mode)
		}
		if conn != nil {
			conn.Close()
		}
		ln.Close()
	}
}

// AW12: the relay refuses root and the Agent's own uid, and accepts its own user.
func TestTheRelayRunsAsItsOwnUserOnly(t *testing.T) {
	if err := CheckRelayUser(0, 1001); err == nil {
		t.Error("root was accepted")
	}
	if err := CheckRelayUser(1001, 1001); err == nil {
		t.Error("the Agent's own uid was accepted")
	}
	if err := CheckRelayUser(1002, 1001); err != nil {
		t.Errorf("the relay's own user was refused: %v", err)
	}
}
