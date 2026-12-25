// Command testharness starts the loopback queue node with one signed entry
// already stored, for the cross-language end-to-end test in
// provider-agent/crates/agent-queue. It is a test fixture, not a deployable
// binary: the lease checker is fixed by environment.
//
// Environment:
//
//	STATE_DIR     directory for the queue store and the replay cache
//	CONSUMER_HEX  32-byte account that holds lease 7
//	GENESIS_HEX   32-byte genesis hash
//	PROVIDER_HEX  32-byte provider account (the audience)
//
// It prints "READY <addr> <producer_key_hex> <queue_id_hex>" on stdout once
// the node is listening, then runs until stdin closes.
package main

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"time"

	"github.com/openinfra/network/internal/compositesig"
	"github.com/openinfra/network/internal/queueentry"
	"github.com/openinfra/network/internal/queuenode"
	"github.com/openinfra/network/internal/queueregistry"
	"github.com/openinfra/network/internal/queuestore"
	"github.com/openinfra/network/pkg/tenantclient"
)

// SeedCiphertext is the payload of the entry the harness stores. The Rust test
// checks for it.
const SeedCiphertext = "ciphertext-seed"

type leases struct{ consumer [32]byte }

// admissions admits the one queue the harness serves, with the producer and the consumer listed.
type admissions struct{ a *queueregistry.Admitted }

func (a admissions) Admitted(id []byte) (*queueregistry.Admitted, bool) {
	cp := *a.a
	cp.QueueID = append([]byte(nil), id...)
	return &cp, true
}

// head is a finalized head at a fixed height; the registry is not read here.
type head struct{ height uint64 }

func (h head) Queue(_, _ [32]byte) (queueregistry.Record, error) {
	return queueregistry.Record{}, fmt.Errorf("not used by the harness")
}

func (h head) FinalizedHeight() (uint64, error) { return h.height, nil }

func (l leases) Consumer(id uint64) ([32]byte, bool) {
	return l.consumer, id == 7
}

func must32(name string) [32]byte {
	var out [32]byte
	b, err := hex.DecodeString(os.Getenv(name))
	if err != nil || len(b) != 32 {
		log.Fatalf("%s must be 32 bytes of hex", name)
	}
	copy(out[:], b)
	return out
}

func main() {
	state := os.Getenv("STATE_DIR")
	if state == "" {
		log.Fatal("STATE_DIR is required")
	}
	consumer := must32("CONSUMER_HEX")
	genesis := must32("GENESIS_HEX")
	provider := must32("PROVIDER_HEX")

	store, err := queuestore.Open(queuestore.Config{
		Enabled:     true,
		Dir:         filepath.Join(state, "store"),
		Now:         time.Now,
		BlockHeight: func() uint64 { return 100 },
	})
	if err != nil {
		log.Fatal(err)
	}
	defer store.Close()

	queueID := []byte("orders")
	producer, err := compositesig.GenerateKey(compositesig.Composite65)
	if err != nil {
		log.Fatal(err)
	}
	ct := []byte(SeedCiphertext)
	ctHash := sha256.Sum256(ct)
	e := queueentry.Entry{
		QueueID:        queueID,
		ProducerKey:    producer.ShortID(),
		Sequence:       1,
		Group:          []byte("g"),
		PayloadHash:    [32]byte{5},
		CiphertextHash: ctHash,
		Deadline:       1000,
	}
	core, err := queueentry.CoreBytes(e)
	if err != nil {
		log.Fatal(err)
	}
	sig, err := producer.Sign("openinfra-queue-entry-v1", core)
	if err != nil {
		log.Fatal(err)
	}
	if err := store.Append(e, sig, ct); err != nil {
		log.Fatal(err)
	}

	node, err := queuenode.New(queuenode.Config{
		MaxQueueBytes: 1 << 30, MaxTotalBytes: 8 << 30,
		Enabled:    true,
		ListenAddr: "127.0.0.1:0",
		Store:      store,
		Leases:     leases{consumer: consumer},
		Genesis:    genesis,
		Provider:   provider,
		ReplayDir:  filepath.Join(state, "replay"),
		Admissions: admissions{&queueregistry.Admitted{
			QueueID: queueID, AdmittedAt: 100,
			Policy: tenantclient.QueuePolicy{ReplicationFactor: 5, WriteQuorum: 3, RetentionDays: 14, MaxReceives: 3, MaxBytes: 2 << 20,
				Owner: [32]byte{1}, Producers: [][]byte{producer.PublicKey()}, Consumers: [][32]byte{consumer}},
		}},
		Registry: head{height: 100},
	})
	if err != nil {
		log.Fatal(err)
	}
	if err := node.Start(); err != nil {
		log.Fatal(err)
	}
	defer node.Close()

	fmt.Fprintf(os.Stdout, "READY %s %s %s\n", node.Addr(),
		hex.EncodeToString(e.ProducerKey[:]), hex.EncodeToString(queueID))
	os.Stdout.Sync()
	// Run until the parent closes stdin.
	r := bufio.NewReader(os.Stdin)
	_, _ = io.Copy(io.Discard, r)
}
