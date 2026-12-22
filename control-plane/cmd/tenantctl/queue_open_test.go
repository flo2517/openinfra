package main

import (
	"bytes"
	"testing"

	"github.com/openinfra/network/internal/compositesig"
	"github.com/openinfra/network/internal/hybridkem"
	"github.com/openinfra/network/internal/queuepayload"
	queuev1 "github.com/openinfra/network/protocol/generated/go/queue/v1"
)

// A node's Receive answer for one entry, as the node builds it from the store.
type answer struct {
	queueID  []byte
	producer *compositesig.PrivateKey
	sk       *hybridkem.PrivateKey
	resp     *queuev1.ReceiveResponse
}

func makeAnswer(t *testing.T) answer {
	t.Helper()
	pk, sk, err := hybridkem.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	ck := newProducer(t)
	queueID := []byte("orders-live")
	producer := compositesig.ShortID(ck.PublicKey())
	ct, ph, err := queuepayload.Seal(pk, queueID, producer, 1, []byte("order #1"))
	if err != nil {
		t.Fatal(err)
	}
	req, _, err := buildEntry(ck, queueID, []byte("g"), [32]byte{}, 1, 500, ct, ph)
	if err != nil {
		t.Fatal(err)
	}
	resp := &queuev1.ReceiveResponse{
		Sequence: req.Sequence, Ciphertext: req.Ciphertext, Signature: req.ProducerSignature,
		PayloadHash: req.PayloadHash, PrevEntryHash: req.PrevEntryHash, Group: req.Group,
		CiphertextHash: req.CiphertextHash, Deadline: req.Deadline,
	}
	return answer{queueID: queueID, producer: ck, sk: sk, resp: resp}
}

func (a answer) open(t *testing.T, resp *queuev1.ReceiveResponse, pinned []byte) ([]byte, error) {
	t.Helper()
	return openReceived(resp, a.queueID, compositesig.ShortID(a.producer.PublicKey()), pinned, a.sk)
}

func cloneResp(r *queuev1.ReceiveResponse) *queuev1.ReceiveResponse {
	return &queuev1.ReceiveResponse{
		Sequence: r.Sequence, Ciphertext: bytes.Clone(r.Ciphertext), Signature: bytes.Clone(r.Signature),
		PayloadHash: bytes.Clone(r.PayloadHash), PrevEntryHash: bytes.Clone(r.PrevEntryHash),
		Group: bytes.Clone(r.Group), CiphertextHash: bytes.Clone(r.CiphertextHash), Deadline: r.Deadline,
	}
}

func TestOpenReceivedHappyPath(t *testing.T) {
	a := makeAnswer(t)
	got, err := a.open(t, a.resp, a.producer.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "order #1" {
		t.Fatalf("plaintext = %q", got)
	}
}

// Each alteration is what a node that lies would return. Every one must be refused.
func TestOpenReceivedRefusesEveryAlteration(t *testing.T) {
	a := makeAnswer(t)
	pinned := a.producer.PublicKey()
	cases := map[string]func(r *queuev1.ReceiveResponse){
		"body changed":         func(r *queuev1.ReceiveResponse) { r.Ciphertext[len(r.Ciphertext)-1] ^= 1 },
		"payload_hash changed": func(r *queuev1.ReceiveResponse) { r.PayloadHash[0] ^= 1 },
		"ciphertext_hash":      func(r *queuev1.ReceiveResponse) { r.CiphertextHash[0] ^= 1 },
		"prev entry changed":   func(r *queuev1.ReceiveResponse) { r.PrevEntryHash[0] ^= 1 },
		"group changed":        func(r *queuev1.ReceiveResponse) { r.Group = []byte("other") },
		"deadline changed":     func(r *queuev1.ReceiveResponse) { r.Deadline++ },
		"sequence changed":     func(r *queuev1.ReceiveResponse) { r.Sequence++ },
		"signature changed":    func(r *queuev1.ReceiveResponse) { r.Signature[0] ^= 1 },
		"signature missing":    func(r *queuev1.ReceiveResponse) { r.Signature = nil },
		"hash field short":     func(r *queuev1.ReceiveResponse) { r.PayloadHash = r.PayloadHash[:31] },
	}
	for name, alter := range cases {
		t.Run(name, func(t *testing.T) {
			bad := cloneResp(a.resp)
			alter(bad)
			if got, err := a.open(t, bad, pinned); err == nil {
				t.Fatalf("altered answer was accepted, plaintext %q", got)
			}
		})
	}
}

// A different producer's key pinned by the consumer: the answer does not verify.
func TestOpenReceivedRefusesAnotherProducerKey(t *testing.T) {
	a := makeAnswer(t)
	other := newProducer(t)
	if _, err := a.open(t, a.resp, other.PublicKey()); err == nil {
		t.Fatal("a pinned key that is not the producer must be refused")
	}
	// The consumer asked for the wrong producer short id.
	wrong := [32]byte{1}
	if _, err := openReceived(a.resp, a.queueID, wrong, a.producer.PublicKey(), a.sk); err == nil {
		t.Fatal("a producer id that does not match the pinned key must be refused")
	}
}

// A body sealed to another consumer does not open here, even with a valid entry.
func TestOpenReceivedRefusesAnotherConsumersKey(t *testing.T) {
	a := makeAnswer(t)
	_, other, err := hybridkem.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	a.sk = other
	if _, err := a.open(t, a.resp, a.producer.PublicKey()); err == nil {
		t.Fatal("a body sealed to another key must not open")
	}
}
