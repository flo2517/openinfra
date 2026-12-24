package main

import (
	"bytes"
	"path/filepath"
	"strings"
	"testing"

	"github.com/openinfra/network/internal/queueregistry"
)

// QG72: a signing node without a state directory is refused, not started in the working directory.
func TestSigningNeedsAStateDirectory(t *testing.T) {
	_, _, err := openNode(nodeSetup{StoreDir: t.TempDir(), NodeKeyFile: "/tmp/k", CertFile: "/tmp/c"})
	if err == nil || !strings.Contains(err.Error(), "--state-dir is required") {
		t.Fatalf("want the state-dir refusal, got %v", err)
	}
}

// QG72: the node key must sit in the state directory, and the state and store must stay apart.
func TestSigningKeyAndDirectoriesStayApart(t *testing.T) {
	dir := t.TempDir()
	state := filepath.Join(dir, "state")
	_, _, err := openNode(nodeSetup{StoreDir: filepath.Join(dir, "store"), StateDir: state,
		NodeKeyFile: filepath.Join(dir, "elsewhere", "k"), CertFile: "/tmp/c"})
	if err == nil || !strings.Contains(err.Error(), "must sit in --state-dir") {
		t.Fatalf("want the key-location refusal, got %v", err)
	}
	_, _, err = openNode(nodeSetup{StoreDir: filepath.Join(dir, "store"), StateDir: filepath.Join(dir, "store", "state"),
		NodeKeyFile: filepath.Join(dir, "store", "state", "k"), CertFile: "/tmp/c"})
	if err == nil || !strings.Contains(err.Error(), "must not contain one another") {
		t.Fatalf("want the nesting refusal, got %v", err)
	}
}

// QG72: an unsigned node takes no state directory from the empty flag, and says nothing about voting.
func TestUnsignedNodeNeedsNoStateDirectory(t *testing.T) {
	var out bytes.Buffer
	dir := t.TempDir()
	node, store, err := openNode(nodeSetup{ListenAddr: "127.0.0.1:0", StoreDir: filepath.Join(dir, "store"),
		ReplayDir: filepath.Join(dir, "replay"), Out: &out, Leases: noLeases{},
		Admissions: queueregistry.NewStore(), Registry: staticChain{height: 1}})
	if err != nil {
		t.Fatalf("an unsigned node must start without --state-dir: %v", err)
	}
	store.Close()
	_ = node
	if strings.Contains(out.String(), "not caught up") {
		t.Fatal("an unsigned node has no vote to lose")
	}
}

// noLeases answers no lease; staticChain is a chain at one height. The unsigned start needs
// both to be present, and they are never asked anything here.
type noLeases struct{}

func (noLeases) Consumer(uint64) ([32]byte, bool) { return [32]byte{}, false }

type staticChain struct{ height uint64 }

func (c staticChain) Queue(_, _ [32]byte) (queueregistry.Record, error) {
	return queueregistry.Record{}, nil
}
func (c staticChain) FinalizedHeight() (uint64, error) { return c.height, nil }
