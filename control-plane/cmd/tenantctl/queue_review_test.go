package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/openinfra/network/internal/hybridkem"
	"github.com/openinfra/network/internal/queuepayload"
)

// P1: a state file bound to one queue refuses another queue's bytes.
func TestStateRefusesAnotherQueueOnTheSamePath(t *testing.T) {
	ck := newProducer(t)
	node := newFakeNode()
	st := statePathIn(t)
	pk, _, _ := hybridkem.GenerateKey()
	seal := func(p [32]byte, seq uint64) ([]byte, [32]byte, error) {
		return queuepayload.Seal(pk, []byte("queue-a"), p, seq, []byte("x"))
	}
	if _, _, err := sendEntry(context.Background(), st, ck, []byte("queue-a"), nil, 500, seal, node.transport); err != nil {
		t.Fatal(err)
	}
	seal2 := func(p [32]byte, seq uint64) ([]byte, [32]byte, error) {
		return queuepayload.Seal(pk, []byte("queue-b"), p, seq, []byte("x"))
	}
	if _, _, err := sendEntry(context.Background(), st, ck, []byte("queue-b"), nil, 500, seal2, node.transport); err == nil ||
		!strings.Contains(err.Error(), "another queue or producer") {
		t.Fatalf("a state for queue-a must refuse queue-b: %v", err)
	}
}

// P2: a missing state file needs --first-send.
func TestMissingStateNeedsFirstSendFlag(t *testing.T) {
	dir := t.TempDir()
	wallet := filepath.Join(dir, "tenant.key")
	os.WriteFile(wallet, bytes.Repeat([]byte{7}, 32), 0o600)
	pub := filepath.Join(dir, "consumer.hex")
	pk, _, _ := hybridkem.GenerateKey()
	os.WriteFile(pub, []byte(hex.EncodeToString(pk.Bytes())), 0o600)
	payload := filepath.Join(dir, "p.txt")
	os.WriteFile(payload, []byte("x"), 0o600)
	args := []string{"--wallet", wallet, "--agent", "127.0.0.1:1", "--genesis-hex", strings.Repeat("01", 32),
		"--provider-hex", strings.Repeat("02", 32), "--lease-id", "7", "--queue-id-hex", "6162",
		"--consumer-key-file", pub, "--payload-file", payload, "--deadline-block", "500"}
	var out strings.Builder
	err := runQueueSend(args, &out)
	if err == nil || !strings.Contains(err.Error(), "--first-send") {
		t.Fatalf("missing state without --first-send must be refused: %v", err)
	}
}

// P3: a second send for the same queue is refused while the first holds the lock.
func TestSecondSendRefusedWhileFirstHoldsTheLock(t *testing.T) {
	statePath := statePathIn(t)
	release, err := acquireSendLock(statePath)
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	if _, err := acquireSendLock(statePath); err == nil || !strings.Contains(err.Error(), "another send") {
		t.Fatalf("the second lock must be refused: %v", err)
	}
	release()
	again, err := acquireSendLock(statePath)
	if err != nil {
		t.Fatalf("the lock must be free after release: %v", err)
	}
	again()
}

// P3, through the command: with the lock held, a send touches no state.
func TestCommandSendRefusedWhileLocked(t *testing.T) {
	dir := t.TempDir()
	wallet := filepath.Join(dir, "tenant.key")
	os.WriteFile(wallet, bytes.Repeat([]byte{7}, 32), 0o600)
	pub := filepath.Join(dir, "consumer.hex")
	pk, _, _ := hybridkem.GenerateKey()
	os.WriteFile(pub, []byte(hex.EncodeToString(pk.Bytes())), 0o600)
	payload := filepath.Join(dir, "p.txt")
	os.WriteFile(payload, []byte("x"), 0o600)
	statePath := wallet + ".queue-" + hex.EncodeToString([]byte("q")) + ".state"
	release, err := acquireSendLock(statePath)
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	args := []string{"--wallet", wallet, "--agent", "127.0.0.1:1", "--genesis-hex", strings.Repeat("01", 32),
		"--provider-hex", strings.Repeat("02", 32), "--lease-id", "7", "--queue-id-hex", hex.EncodeToString([]byte("q")),
		"--consumer-key-file", pub, "--payload-file", payload, "--deadline-block", "500", "--first-send"}
	var out strings.Builder
	if err := runQueueSend(args, &out); err == nil || !strings.Contains(err.Error(), "another send") {
		t.Fatalf("a locked queue must refuse the send: %v", err)
	}
	if _, err := os.Stat(statePath); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("a refused send must not create state")
	}
}

// P5: the operator can drop a pending entry, and says so.
func TestAbandonPendingIsExplicit(t *testing.T) {
	ck := newProducer(t)
	node := newFakeNode()
	node.dropBefore = 1
	st := statePathIn(t)
	pk, _, _ := hybridkem.GenerateKey()
	seal := func(p [32]byte, seq uint64) ([]byte, [32]byte, error) {
		return queuepayload.Seal(pk, []byte("q"), p, seq, []byte("x"))
	}
	_, _, _ = sendEntry(context.Background(), st, ck, []byte("q"), nil, 500, seal, node.transport)
	var out strings.Builder
	if err := abandonPending(st, &out); err != nil {
		t.Fatal(err)
	}
	loaded, _ := loadProducerState(st)
	if loaded.Pending != nil || loaded.Sequence != 0 {
		t.Fatalf("state after abandon = %+v", loaded)
	}
	if !strings.Contains(out.String(), "abandoned pending sequence 1") {
		t.Fatalf("output = %q", out.String())
	}
}

// P4: the state is written through a temp file that is gone after the rename.
func TestStateWriteLeavesNoTempFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "s.state")
	if err := writeStateAtomic(path, []byte(`{"sequence":3}`)); err != nil {
		t.Fatal(err)
	}
	entries, _ := os.ReadDir(dir)
	if len(entries) != 1 {
		t.Fatalf("directory holds %d entries, want only the state", len(entries))
	}
	got, _ := os.ReadFile(path)
	if string(got) != `{"sequence":3}` {
		t.Fatalf("state = %q", got)
	}
}

// R3: two different binary payloads print as different output.
func TestOpenedBinaryPayloadsPrintDistinctly(t *testing.T) {
	var a, b strings.Builder
	writeOpened(&a, 1, []byte{0xff, 0xfe, 0x00})
	writeOpened(&b, 1, []byte{0xff, 0xfd, 0x00})
	if a.String() == b.String() {
		t.Fatal("different payloads printed the same")
	}
	if !strings.Contains(a.String(), base64.StdEncoding.EncodeToString([]byte{0xff, 0xfe, 0x00})) {
		t.Fatalf("output is not base64: %q", a.String())
	}
}
