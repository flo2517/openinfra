package queuenode

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"github.com/openinfra/network/internal/callerauth"
	"google.golang.org/protobuf/proto"
	"testing"
	"time"

	"google.golang.org/grpc/codes"

	"github.com/openinfra/network/internal/queueentry"
	"github.com/openinfra/network/internal/queueregistry"
	"github.com/openinfra/network/internal/queuereplica"
	"github.com/openinfra/network/internal/queuestore"
	"github.com/openinfra/network/pkg/tenantclient"
	queuev1 "github.com/openinfra/network/protocol/generated/go/queue/v1"
)

// repairFixture is a signing node that holds sequences 1 to 3, admitted with a replica set that
// lists the fixture's caller. It returns the replica set and the entries it holds.
func repairFixture(t *testing.T) (*fixture, [][]byte, []queueentry.Entry) {
	t.Helper()
	f := newFixture(t)
	f.repairKey, f.repairCert = repairCertFor(t, f, f.caller, f.account)
	st, state := separateStore(t, f)
	signer, err := InitReplica(st, queuereplica.NodeKeyPath(state))
	if err != nil {
		t.Fatal(err)
	}
	f.store, f.signer, f.cert = st, signer, certFor(t, f, signer)
	var set [][]byte
	set = append(set, f.account[:])
	for i := 0; i < 4; i++ {
		var p [32]byte
		rand.Read(p[:])
		set = append(set, p[:])
	}
	var providers [][32]byte
	for _, p := range set {
		var id [32]byte
		copy(id[:], p)
		providers = append(providers, id)
	}
	commit, err := tenantclient.ReplicaSetCommitment(providers)
	if err != nil {
		t.Fatal(err)
	}
	f.admissions = fakeAdmissions{string(f.queueID): &queueregistry.Admitted{
		QueueID: f.queueID, AdmittedAt: 1000, ReplicaSet: commit,
		Policy: tenantclient.QueuePolicy{ReplicationFactor: 5, WriteQuorum: 3, RetentionDays: 14, MaxReceives: 3, MaxBytes: 2 << 20,
			Owner: [32]byte{1}, Producers: [][]byte{f.producer.PublicKey()}, Consumers: [][32]byte{f.account}},
	}}
	f.start(t)
	var prev [32]byte
	var entries []queueentry.Entry
	for seq := uint64(1); seq <= 3; seq++ {
		e := f.appendOK(t, seq, prev, []byte{byte(seq)})
		h, err := queueentry.EntryHash(e)
		if err != nil {
			t.Fatal(err)
		}
		prev = h
		entries = append(entries, e)
	}
	return f, set, entries
}

func (f *fixture) answerReq(seq uint64, challenge [32]byte, set [][]byte) *queuev1.RepairAnswerRequest {
	return &queuev1.RepairAnswerRequest{QueueId: f.queueID, ProducerKey: producerShort(f), Sequence: seq,
		Challenge: challenge[:], ReplicaSet: set, ReplicaCertificate: f.repairCert}
}

func TestRepairAnswerIsSignedForTheChallengeAndHeight(t *testing.T) {
	f, set, entries := repairFixture(t)
	var challenge [32]byte
	rand.Read(challenge[:])
	var resp queuev1.RepairAnswerResponse
	if err := f.signed(t, PathRepairAnswer, f.answerReq(2, challenge, set), &resp, f.repairKey, 7); err != nil {
		t.Fatalf("RepairAnswer: %v", err)
	}
	if !resp.Found {
		t.Fatal("sequence 2 is held but the answer says not found")
	}
	want, _ := queueentry.EntryHash(entries[1])
	if !bytes.Equal(resp.EntryHash, want[:]) {
		t.Fatal("answer names the wrong entry hash")
	}
	var provider, key [32]byte
	copy(provider[:], resp.Provider)
	copy(key[:], resp.ReplicaKey)
	if key != f.signer.PublicKey() {
		t.Fatal("answer is not from this node's key")
	}
	if !queuestore.VerifyRepairAnswer(ed25519.PublicKey(key[:]), resp.Signature, f.genesis, provider, f.queueID,
		challenge, want, 2, resp.Height) {
		t.Fatal("answer does not verify for this challenge")
	}
	if resp.Height == 0 {
		t.Fatal("answer carries no height")
	}
}

func TestRepairAnswerNotFoundForAMissingSequence(t *testing.T) {
	f, set, _ := repairFixture(t)
	var challenge [32]byte
	var resp queuev1.RepairAnswerResponse
	if err := f.signed(t, PathRepairAnswer, f.answerReq(9, challenge, set), &resp, f.repairKey, 7); err != nil {
		t.Fatalf("RepairAnswer: %v", err)
	}
	if resp.Found || len(resp.Signature) != 0 {
		t.Fatal("a missing sequence was answered as held")
	}
}

func TestRepairRefusesACallerOutsideTheReplicaSet(t *testing.T) {
	f, set, _ := repairFixture(t)
	_, outsider, _ := ed25519.GenerateKey(rand.Reader)
	var acct [32]byte
	copy(acct[:], outsider.Public().(ed25519.PublicKey))
	nodeKey, cert := repairCertFor(t, f, outsider, acct)
	req := f.answerReq(1, [32]byte{}, set)
	req.ReplicaCertificate = cert
	var resp queuev1.RepairAnswerResponse
	err := f.signed(t, PathRepairAnswer, req, &resp, nodeKey, 8)
	wantCode(t, err, codes.PermissionDenied, "caller not in the replica set")
}

func TestRepairRefusesAReplicaSetThatIsNotTheAdmitted(t *testing.T) {
	f, set, _ := repairFixture(t)
	other := append([][]byte{}, set...)
	other[1] = make([]byte, 32)
	rand.Read(other[1])
	var resp queuev1.RepairAnswerResponse
	var challenge [32]byte
	err := f.signed(t, PathRepairAnswer, f.answerReq(1, challenge, other), &resp, f.repairKey, 7)
	wantCode(t, err, codes.PermissionDenied, "replica set that is not the admitted one")
}

func TestRepairReadReturnsTheRunWithItsLimits(t *testing.T) {
	f, set, entries := repairFixture(t)
	read := func(max uint32, maxBytes uint32) *queuev1.RepairReadResponse {
		t.Helper()
		var resp queuev1.RepairReadResponse
		req := &queuev1.RepairReadRequest{QueueId: f.queueID, ProducerKey: producerShort(f),
			FromSequence: 1, MaxEntries: max, MaxBytes: maxBytes, ReplicaSet: set, ReplicaCertificate: f.repairCert}
		if err := f.signed(t, PathRepairRead, req, &resp, f.repairKey, 7); err != nil {
			t.Fatalf("RepairRead: %v", err)
		}
		return &resp
	}
	all := read(0, 0)
	if len(all.Bodies) != 3 {
		t.Fatalf("full run has %d bodies, want 3", len(all.Bodies))
	}
	for i, b := range all.Bodies {
		if b.Sequence != entries[i].Sequence || b.Deadline != entries[i].Deadline {
			t.Fatalf("body %d does not match its entry", i)
		}
	}
	if got := read(2, 0); len(got.Bodies) != 2 {
		t.Fatalf("max_entries 2 returned %d", len(got.Bodies))
	}
	if got := read(0, 1); len(got.Bodies) != 0 {
		t.Fatalf("a byte cap smaller than the first body returned %d", len(got.Bodies))
	}
	// A request above the node's cap is clipped, never served beyond it.
	if got := read(1000, 1<<30); len(got.Bodies) != 3 {
		t.Fatalf("oversized request returned %d, want the 3 held", len(got.Bodies))
	}
}

func producerShort(f *fixture) []byte {
	id := f.producer.ShortID()
	return id[:]
}

// QG85: once the certificate has ended, the node answers nothing.
func TestRepairAnswerStopsWhenTheCertificateEnds(t *testing.T) {
	f, set, _ := repairFixture(t)
	var challenge [32]byte
	var before queuev1.RepairAnswerResponse
	if err := f.signed(t, PathRepairAnswer, f.answerReq(1, challenge, set), &before, f.repairKey, 7); err != nil || !before.Found {
		t.Fatalf("before expiry: found=%v err=%v", before.Found, err)
	}
	f.now = f.now.Add(2 * time.Hour)
	var after queuev1.RepairAnswerResponse
	err := f.signed(t, PathRepairAnswer, f.answerReq(1, challenge, set), &after, f.repairKey, 7)
	wantCode(t, err, codes.PermissionDenied, "after expiry")
	if after.Found {
		t.Fatal("an expired certificate still answered")
	}
}

// QG91: a stranger's requests are refused on membership before they spend the caller limit, so
// they cannot block a real replica.
func TestStrangersCannotUseUpTheRepairLimit(t *testing.T) {
	f, set, _ := repairFixture(t)
	_, outsider, _ := ed25519.GenerateKey(rand.Reader)
	var acct [32]byte
	copy(acct[:], outsider.Public().(ed25519.PublicKey))
	nodeKey, cert := repairCertFor(t, f, outsider, acct)
	var challenge [32]byte
	for i := 0; i < repairPerCallerPerMinute+50; i++ {
		var resp queuev1.RepairAnswerResponse
		req := f.answerReq(1, challenge, set)
		req.ReplicaCertificate = cert
		err := f.signed(t, PathRepairAnswer, req, &resp, nodeKey, 8)
		wantCode(t, err, codes.PermissionDenied, "stranger")
	}
	var resp queuev1.RepairAnswerResponse
	if err := f.signed(t, PathRepairAnswer, f.answerReq(1, challenge, set), &resp, f.repairKey, 7); err != nil || !resp.Found {
		t.Fatalf("a real replica was blocked after strangers: found=%v err=%v", resp.Found, err)
	}
}

// repairCertFor makes a node key and a replica certificate for provider account, signed by the
// provider's key. The node key signs repair requests; the certificate names it.
func repairCertFor(t *testing.T, f *fixture, providerKey ed25519.PrivateKey, account [32]byte) (ed25519.PrivateKey, []byte) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	c := queuereplica.Certificate{Genesis: f.genesis, Provider: account, Purpose: queuereplica.Purpose,
		IssuedAt: uint64(f.now.Add(-time.Minute).Unix()), NotAfter: uint64(f.now.Add(time.Hour).Unix())}
	copy(c.NodeKey[:], pub)
	copy(c.Signature[:], ed25519.Sign(providerKey, queuereplica.Message(c)))
	raw, err := queuereplica.MarshalCertificate(c)
	if err != nil {
		t.Fatal(err)
	}
	return priv, raw
}

// QG98: a stranger's forged certificate names a real member as its provider, with the stranger's
// own node key, signed by the stranger. Membership and the node-key match pass, but the certificate
// does not verify, so the request must not spend the node's repair limit: a real replica still answers.
func TestForgedCertificatesCannotUseUpTheRepairLimit(t *testing.T) {
	f, set, _ := repairFixture(t)
	_, strangerKey, _ := ed25519.GenerateKey(rand.Reader)
	pub, nodePriv, _ := ed25519.GenerateKey(rand.Reader)
	c := queuereplica.Certificate{Genesis: f.genesis, Provider: f.account, Purpose: queuereplica.Purpose,
		IssuedAt: uint64(f.now.Add(-time.Minute).Unix()), NotAfter: uint64(f.now.Add(time.Hour).Unix())}
	copy(c.NodeKey[:], pub)
	copy(c.Signature[:], ed25519.Sign(strangerKey, queuereplica.Message(c)))
	forged, err := queuereplica.MarshalCertificate(c)
	if err != nil {
		t.Fatal(err)
	}
	var challenge [32]byte
	for i := 0; i < repairPerCallerPerMinute+50; i++ {
		var resp queuev1.RepairAnswerResponse
		req := f.answerReq(1, challenge, set)
		req.ReplicaCertificate = forged
		err := f.signed(t, PathRepairAnswer, req, &resp, nodePriv, 8)
		wantCode(t, err, codes.PermissionDenied, "forged certificate")
	}
	var resp queuev1.RepairAnswerResponse
	if err := f.signed(t, PathRepairAnswer, f.answerReq(1, challenge, set), &resp, f.repairKey, 7); err != nil || !resp.Found {
		t.Fatalf("a real replica was blocked by forged certificates: found=%v err=%v", resp.Found, err)
	}
}

// The present-key cache bounds chain reads: a thousand forged certificates that name a member cause
// one read, a stranger that names no member causes none, and a real replica still gets through.
func TestForgedCertificatesCauseOneChainRead(t *testing.T) {
	f, set, _ := repairFixture(t)
	reads := f.presentReads
	_, strangerKey, _ := ed25519.GenerateKey(rand.Reader)
	pub, nodePriv, _ := ed25519.GenerateKey(rand.Reader)
	c := queuereplica.Certificate{Genesis: f.genesis, Provider: f.account, Purpose: queuereplica.Purpose,
		IssuedAt: uint64(f.now.Add(-time.Minute).Unix()), NotAfter: uint64(f.now.Add(time.Hour).Unix())}
	copy(c.NodeKey[:], pub)
	copy(c.Signature[:], ed25519.Sign(strangerKey, queuereplica.Message(c)))
	forged, err := queuereplica.MarshalCertificate(c)
	if err != nil {
		t.Fatal(err)
	}
	var challenge [32]byte
	for i := 0; i < 1000; i++ {
		var resp queuev1.RepairAnswerResponse
		req := f.answerReq(1, challenge, set)
		req.ReplicaCertificate = forged
		wantCode(t, f.signed(t, PathRepairAnswer, req, &resp, nodePriv, 8), codes.PermissionDenied, "forged certificate")
	}
	if got := f.presentReads - reads; got != 1 {
		t.Fatalf("1000 forged certificates caused %d chain reads, want 1", got)
	}
	_, outsider, _ := ed25519.GenerateKey(rand.Reader)
	var acct [32]byte
	copy(acct[:], outsider.Public().(ed25519.PublicKey))
	nodeKey, outCert := repairCertFor(t, f, outsider, acct)
	before := f.presentReads
	var resp queuev1.RepairAnswerResponse
	req := f.answerReq(1, challenge, set)
	req.ReplicaCertificate = outCert
	wantCode(t, f.signed(t, PathRepairAnswer, req, &resp, nodeKey, 9), codes.PermissionDenied, "outsider")
	if f.presentReads != before {
		t.Fatalf("a request that names no member caused a chain read")
	}
	if err := f.signed(t, PathRepairAnswer, f.answerReq(1, challenge, set), &resp, f.repairKey, 7); err != nil || !resp.Found {
		t.Fatalf("a real replica was blocked: found=%v err=%v", resp.Found, err)
	}
}

// QG106: the request allowance is per provider, so a rotated node key of the same provider does not
// renew it. Each request gets its own nonce, so the replay record cannot refuse them first.
func TestKeyRotationGivesNoNewRepairAllowance(t *testing.T) {
	f, set, _ := repairFixture(t)
	var challenge [32]byte
	signWith := func(signer ed25519.PrivateKey, cert []byte, n int) error {
		var resp queuev1.RepairAnswerResponse
		req := f.answerReq(1, challenge, set)
		req.ReplicaCertificate = cert
		body, err := proto.Marshal(req)
		if err != nil {
			t.Fatal(err)
		}
		nonce := [callerauth.NonceLen]byte{byte(n), byte(n >> 8), 7}
		creq, err := callerauth.Sign(signer, f.genesis, f.provider, PathRepairAnswer, 7, nonce, uint64(f.now.Add(time.Minute).Unix()), frameOf(body))
		if err != nil {
			t.Fatal(err)
		}
		return f.send(t, PathRepairAnswer, creq, body, &resp)
	}
	for i := 0; i < repairPerCallerPerMinute; i++ {
		if err := signWith(f.repairKey, f.repairCert, i+1); err != nil {
			t.Fatalf("request %d within the allowance: %v", i+1, err)
		}
	}
	rotatedKey, rotatedCert := repairCertFor(t, f, f.caller, f.account)
	wantCode(t, signWith(rotatedKey, rotatedCert, 1000), codes.ResourceExhausted, "after a key rotation")
}
