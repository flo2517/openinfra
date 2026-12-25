package main

import (
	"io"

	"errors"
	"github.com/openinfra/network/pkg/tenantwallet"

	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"github.com/openinfra/network/internal/queueregistry"
	"github.com/openinfra/network/pkg/tenantclient"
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
// startNode starts a node that admits the test producer and the extra
// producers (for example the wallet's own composite key) for consumer.
func startNode(t *testing.T, consumer, genesis, provider [32]byte, extra ...[]byte) (string, string) {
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
	node, err := queuenode.New(queuenode.Config{MaxQueueBytes: 1 << 30, MaxTotalBytes: 8 << 30,
		Enabled: true, ListenAddr: "127.0.0.1:0", Store: store, Leases: queueLeases{consumer: consumer},
		Genesis: genesis, Provider: provider, ReplayDir: filepath.Join(dir, "replay"),
		Admissions: testAdmissions{admitted: &queueregistry.Admitted{
			QueueID: []byte("orders"), AdmittedAt: 100,
			Policy: tenantclient.QueuePolicy{ReplicationFactor: 5, WriteQuorum: 3, RetentionDays: 14, MaxReceives: 3, MaxBytes: 1 << 20,
				Owner: [32]byte{1}, Producers: append([][]byte{producer.PublicKey()}, extra...), Consumers: [][32]byte{consumer}},
		}},
		Registry: testHead{height: 100},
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

	// A raw receive verifies nothing, so it records no delivery, and ack refuses
	// before it asks the node. The open path (round trip test) is the one that acks.
	var ack bytes.Buffer
	err := runQueue(append([]string{"ack", "--sequence", "1"}, common...), &ack)
	if err == nil || !strings.Contains(err.Error(), "was not opened by this consumer") {
		t.Fatalf("ack after a raw receive must be refused, got %v", err)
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

// testAdmissions admits every queue id the test asks for, with the same
// producer and consumer lists. The lists are what the node checks here.
type testAdmissions struct{ admitted *queueregistry.Admitted }

func (a testAdmissions) Admitted(id []byte) (*queueregistry.Admitted, bool) {
	cp := *a.admitted
	cp.QueueID = append([]byte(nil), id...)
	return &cp, true
}

// testHead is a finalized head at a fixed height; the registry is not read here.
type testHead struct{ height uint64 }

func (h testHead) Queue(_, _ [32]byte) (queueregistry.Record, error) {
	return queueregistry.Record{}, errors.New("not used by the node tests")
}

func (h testHead) FinalizedHeight() (uint64, error) { return h.height, nil }

// senderPublicKey rebuilds the composite public key that the send command
// derives from a plaintext wallet, so the node can admit it.
func senderPublicKey(t *testing.T, wallet string) []byte {
	t.Helper()
	noPassphrase := func(string) ([]byte, error) { return nil, errors.New("plaintext wallet needs no passphrase") }
	edSeed, err := tenantwallet.LoadSeed(wallet, noPassphrase, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	mlSeed, err := loadOrCreateMLDSASeed(wallet, noPassphrase)
	if err != nil {
		t.Fatal(err)
	}
	full := append(append([]byte(nil), edSeed...), mlSeed...)
	ck, err := compositesig.NewPrivateKey(compositesig.Composite65, full)
	if err != nil {
		t.Fatal(err)
	}
	return ck.PublicKey()
}
