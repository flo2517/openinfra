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
