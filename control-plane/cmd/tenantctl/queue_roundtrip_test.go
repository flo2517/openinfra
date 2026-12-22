package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/openinfra/network/internal/compositesig"
	"github.com/openinfra/network/internal/hybridkem"
	"github.com/openinfra/network/internal/queuepayload"
	queuev1 "github.com/openinfra/network/protocol/generated/go/queue/v1"
)

// Round trip through the real loopback queue node (gRPC, signed headers,
// composite producer signature): send, a crash after the node stored the
// entry, the resend, receive with the consumer's checks (opens the body and
// verifies the producer's signature against the pinned key), and ack.
func TestRoundTripThroughTheNodeWithCrashAndResend(t *testing.T) {
	dir := t.TempDir()
	seed := bytes.Repeat([]byte{7}, 32)
	wallet := filepath.Join(dir, "tenant.key")
	if err := os.WriteFile(wallet, seed, 0o600); err != nil {
		t.Fatal(err)
	}
	key := ed25519.NewKeyFromSeed(seed)
	var consumer [32]byte
	copy(consumer[:], key.Public().(ed25519.PublicKey))
	genesis := [32]byte{1, 2, 3}
	provider := [32]byte{9, 9}
	addr, _ := startNode(t, consumer, genesis, provider, senderPublicKey(t, wallet))

	pk, sk, err := hybridkem.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	keyFile := filepath.Join(dir, "consumer.hex")
	if err := os.WriteFile(keyFile, []byte(hex.EncodeToString(pk.Bytes())), 0o600); err != nil {
		t.Fatal(err)
	}
	privFile := filepath.Join(dir, "consumer.priv")
	if err := os.WriteFile(privFile, []byte(hex.EncodeToString(sk.Bytes())), 0o600); err != nil {
		t.Fatal(err)
	}
	queueID := []byte("orders-live")
	queueHex := hex.EncodeToString(queueID)
	payload1 := filepath.Join(dir, "p1.txt")
	payload2 := filepath.Join(dir, "p2.txt")
	os.WriteFile(payload1, []byte("order #1"), 0o600)
	os.WriteFile(payload2, []byte("order #2"), 0o600)

	qf := &queueFlags{wallet: wallet, agent: addr, genesisHex: hex.EncodeToString(genesis[:]),
		providerHex: hex.EncodeToString(provider[:]), leaseID: 7, ttl: 5 * time.Minute}

	// The producer key the command will use, for the crash simulation.
	ed := seed
	ml, err := loadOrCreateMLDSASeed(wallet, func(string) ([]byte, error) { return nil, errors.New("no prompt") })
	if err != nil {
		t.Fatal(err)
	}
	full := append(append([]byte(nil), ed...), ml...)
	ck, err := compositesig.NewPrivateKey(compositesig.Composite65, full)
	if err != nil {
		t.Fatal(err)
	}
	producer := compositesig.ShortID(ck.PublicKey())
	qf.queueID = queueHex
	qf.producerHex = hex.EncodeToString(producer[:])
	statePath := wallet + ".queue-" + queueHex + ".state"

	// Crash simulation: the node stores sequence 1, then the reply is lost.
	lost := func(ctx context.Context, req *queuev1.AppendRequest) (string, error) {
		var resp queuev1.AppendResponse
		if err := callQueue(qf, "Append", req, &resp); err != nil {
			return "", err
		}
		return "", errors.New("reply lost after the node stored the entry")
	}
	sealer := func(p [32]byte, seq uint64) ([]byte, [32]byte, error) {
		return queuepayload.Seal(pk, queueID, p, seq, []byte("order #1"))
	}
	if _, _, err := sendEntry(context.Background(), statePath, ck, queueID, nil, 500, sealer, lost); err == nil {
		t.Fatal("the lost reply must surface")
	}

	// The retry, through the command: it resends the stored bytes, and the node
	// answers already_stored.
	var out strings.Builder
	// A pending entry is resent without a payload file: a payload given while one
	// is pending is refused, so it is not read as sent.
	sendArgs := func(payload string) []string {
		args := []string{"--wallet", wallet, "--agent", addr, "--genesis-hex", qf.genesisHex,
			"--provider-hex", qf.providerHex, "--lease-id", "7", "--queue-id-hex", queueHex,
			"--consumer-key-file", keyFile, "--deadline-block", "500"}
		if payload != "" {
			args = append(args, "--payload-file", payload)
		}
		return args
	}
	if err := runQueueSend(sendArgs(payload1), &out); err == nil {
		t.Fatal("a payload file while an entry is pending must be refused")
	}
	if err := runQueueSend(sendArgs(""), &out); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "sequence: 1\nresult: already_stored") {
		t.Fatalf("retry output = %q", out.String())
	}

	// The next message is sequence 2 and is stored.
	out.Reset()
	if err := runQueueSend(sendArgs(payload2), &out); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "sequence: 2\nresult: stored") {
		t.Fatalf("second send output = %q", out.String())
	}

	// Receive sequence 1 through the command: the consumer opens the body and
	// checks the producer's signature against the pinned key.
	pubFile := filepath.Join(dir, "producer.pub")
	if err := os.WriteFile(pubFile, []byte(hex.EncodeToString(ck.PublicKey())), 0o600); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	recv := []string{"--wallet", wallet, "--agent", addr, "--genesis-hex", qf.genesisHex,
		"--provider-hex", qf.providerHex, "--lease-id", "7", "--queue-id-hex", queueHex,
		"--producer-hex", qf.producerHex, "--consumer-private-file", privFile, "--producer-pub-file", pubFile}
	if err := runQueueReceive(recv, &out); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), `"sequence":1`) || !strings.Contains(out.String(), `"plaintext_base64":"`+base64.StdEncoding.EncodeToString([]byte("order #1"))+`"`) {
		t.Fatalf("receive output = %q", out.String())
	}

	// Ack it, then sequence 2 is next.
	var ack queuev1.AckResponse
	rec, err := loadConsumerRecord(consumerRecordPath(qf.wallet, queueID), queueID, producer)
	if err != nil || rec.Delivered == nil {
		t.Fatalf("the delivery must be recorded before the ack: %v", err)
	}
	eh, err := hex.DecodeString(rec.Delivered.EntryHash)
	if err != nil {
		t.Fatal(err)
	}
	if err := callQueue(qf, "Ack", &queuev1.AckRequest{QueueId: queueID, ProducerKey: producer[:], Sequence: 1, EntryHash: eh}, &ack); err != nil {
		t.Fatal(err)
	}
	if ack.Result == "" {
		t.Fatal("ack gave no result")
	}
}
