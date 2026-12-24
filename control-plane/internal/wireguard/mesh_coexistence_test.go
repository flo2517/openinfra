package wireguard

import (
	"context"
	"fmt"
	"net/netip"
	"os"
	"regexp"
	"slices"
	"strconv"
	"testing"
	"time"
)

// ADR-065 §9 and ADR-012 §7: the overlay stays usable for one release beside the
// Agent's mesh. On one host, with the default settings of both, they share no
// UDP port, no address and no interface.
func TestOverlayStaysUsableBesideTheMesh(t *testing.T) {
	source, err := os.ReadFile("../../../provider-agent/crates/agent-core/src/lib.rs")
	if err != nil {
		t.Fatal(err)
	}
	found := regexp.MustCompile(`ports: "(\d+)-(\d+)"\.to_string\(\)`).FindSubmatch(source)
	if found == nil {
		t.Fatal("the Agent's default mesh port range was not found")
	}
	meshFirst, _ := strconv.Atoi(string(found[1]))
	meshLast, _ := strconv.Atoi(string(found[2]))
	if DefaultFirstPort <= meshLast && meshFirst <= DefaultLastPort {
		t.Fatalf("overlay ports %d-%d overlap the mesh's %d-%d", DefaultFirstPort, DefaultLastPort, meshFirst, meshLast)
	}

	var commands [][]string
	backend := NewCommandBackend("openinfra0")
	backend.Runner = func(_ context.Context, name string, args ...string) ([]byte, error) {
		commands = append(commands, append([]string{name}, args...))
		return nil, nil
	}
	manager, err := NewManager(backend, DefaultFirstPort, DefaultLastPort)
	if err != nil {
		t.Fatal(err)
	}
	// Every mesh address is in this prefix (ADR-065 §5).
	mesh := netip.MustParsePrefix("10.254.0.0/27")
	for i := 0; i <= DefaultLastPort-DefaultFirstPort; i++ {
		id := fmt.Sprintf("workload-%d", i)
		allocation, err := manager.Allocate(context.Background(), Request{
			WorkloadID: id, LeaseID: id, ContainerID: id, ExpiresAt: time.Now().Add(time.Hour),
		})
		if err != nil {
			t.Fatal(err)
		}
		address := netip.MustParsePrefix(allocation.Address).Addr()
		if mesh.Contains(address) {
			t.Fatalf("overlay address %s is a mesh address", address)
		}
	}
	for _, command := range commands {
		if command[0] == "wg" && !slices.Equal(command[:3], []string{"wg", "set", "openinfra0"}) {
			t.Fatalf("the overlay touched another interface: %v", command)
		}
	}
	if err := manager.Revoke(context.Background(), "workload-0"); err != nil {
		t.Fatal(err)
	}
}
