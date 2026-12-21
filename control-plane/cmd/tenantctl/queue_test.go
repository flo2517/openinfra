package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/openinfra/network/internal/compositesig"
	"github.com/openinfra/network/internal/queueentry"
	"github.com/openinfra/network/internal/queuenode"
	"github.com/openinfra/network/internal/queuestore"
)

type queueLeases struct{ consumer [32]byte }

func (l queueLeases) Consumer(id uint64) ([32]byte, bool) { return l.consumer, id == 7 }

// startNode runs the real loopback queue node with one signed entry stored for
// queue "orders", produced by a fresh composite key. It returns the node's
// address and the producer short id.
func startNode(t *testing.T, consumer, genesis, provider [32]byte) (string, string) {
	t.Helper()
	dir := t.TempDir()
	store, err := queuestore.Open(queuestore.Config{
		Enabled: true, Dir: filepath.Join(dir, "store"), Now: time.Now,
		BlockHeight: func() uint64 { return 100 },
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(store.Close)
	producer, err := compositesig.GenerateKey(compositesig.Composite65)
	if err != nil {
		t.Fatal(err)
	}
	ct := []byte("ciphertext-from-test")
	e := queueentry.Entry{
		QueueID: []byte("orders"), ProducerKey: producer.ShortID(), Sequence: 1,
		Group: []byte("g"), PayloadHash: [32]byte{5}, CiphertextHash: sha256.Sum256(ct), Deadline: 1000,
	}
	core, err := queueentry.CoreBytes(e)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := producer.Sign("openinfra-queue-entry-v1", core)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Append(e, sig, ct); err != nil {
		t.Fatal(err)
	}
	node, err := queuenode.New(queuenode.Config{
		Enabled: true, ListenAddr: "127.0.0.1:0", Store: store, Leases: queueLeases{consumer: consumer},
		Genesis: genesis, Provider: provider, ReplayDir: filepath.Join(dir, "replay"),
		Height: func() (uint64, error) { return 100, nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := node.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = node.Close() })
	return node.Addr(), hex.EncodeToString(e.ProducerKey[:])
}

func TestQueueReceiveAndAckThroughTheNode(t *testing.T) {
	seed := bytes.Repeat([]byte{7}, 32)
	key := ed25519.NewKeyFromSeed(seed)
	var consumer [32]byte
	copy(consumer[:], key.Public().(ed25519.PublicKey))
	genesis := [32]byte{1, 2, 3}
	provider := [32]byte{9, 9}

	walletPath := filepath.Join(t.TempDir(), "wallet.seed")
	if err := os.WriteFile(walletPath, seed, 0o600); err != nil {
		t.Fatal(err)
	}
	addr, producer := startNode(t, consumer, genesis, provider)
	common := []string{
		"--wallet", walletPath, "--agent", addr,
		"--genesis-hex", hex.EncodeToString(genesis[:]),
		"--provider-hex", hex.EncodeToString(provider[:]),
		"--lease-id", "7", "--queue-id", "orders", "--producer-hex", producer,
	}

	var recv bytes.Buffer
	if err := runQueue(append([]string{"receive"}, common...), &recv); err != nil {
		t.Fatalf("receive: %v", err)
	}
	var got struct {
		Sequence         uint64 `json:"sequence"`
		CiphertextBase64 string `json:"ciphertext_base64"`
	}
	if err := json.Unmarshal(recv.Bytes(), &got); err != nil {
		t.Fatalf("receive output %q: %v", recv.String(), err)
	}
	ct, _ := base64.StdEncoding.DecodeString(got.CiphertextBase64)
	if got.Sequence != 1 || string(ct) != "ciphertext-from-test" {
		t.Fatalf("receive returned %+v", got)
	}

	var ack bytes.Buffer
	if err := runQueue(append([]string{"ack", "--sequence", "1"}, common...), &ack); err != nil {
		t.Fatalf("ack: %v", err)
	}
	if !strings.Contains(ack.String(), `"acked"`) {
		t.Fatalf("ack output %q", ack.String())
	}
}

func TestQueueRefusesWrongGenesis(t *testing.T) {
	seed := bytes.Repeat([]byte{7}, 32)
	key := ed25519.NewKeyFromSeed(seed)
	var consumer [32]byte
	copy(consumer[:], key.Public().(ed25519.PublicKey))
	genesis := [32]byte{1, 2, 3}
	provider := [32]byte{9, 9}
	walletPath := filepath.Join(t.TempDir(), "wallet.seed")
	if err := os.WriteFile(walletPath, seed, 0o600); err != nil {
		t.Fatal(err)
	}
	addr, producer := startNode(t, consumer, genesis, provider)
	wrong := [32]byte{4, 5, 6}
	err := runQueue([]string{"receive", "--wallet", walletPath, "--agent", addr,
		"--genesis-hex", hex.EncodeToString(wrong[:]),
		"--provider-hex", hex.EncodeToString(provider[:]),
		"--lease-id", "7", "--queue-id", "orders", "--producer-hex", producer}, &bytes.Buffer{})
	if err == nil {
		t.Fatal("a request signed for another chain must be refused")
	}
}

func TestQueueRefusesNonLoopbackAgent(t *testing.T) {
	err := runQueue([]string{"receive", "--wallet", "x", "--agent", "203.0.113.5:7000",
		"--genesis-hex", strings.Repeat("00", 32), "--provider-hex", strings.Repeat("00", 32),
		"--lease-id", "7", "--queue-id", "orders", "--producer-hex", strings.Repeat("00", 32)}, &bytes.Buffer{})
	if err == nil || !strings.Contains(err.Error(), "loopback") {
		t.Fatalf("want a loopback refusal, got %v", err)
	}
}
