package main

import (
	"context"
	"crypto/ed25519"
	"errors"
	"net"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"encoding/hex"
	"github.com/openinfra/network/internal/hybridkem"
	"github.com/openinfra/network/internal/queuenode"
	"github.com/openinfra/network/internal/queuepayload"
	"github.com/openinfra/network/internal/queuequery"
	"github.com/openinfra/network/internal/queueregistry"
	"github.com/openinfra/network/internal/queuestore"
	"github.com/openinfra/network/pkg/tenantclient"
	queuev1 "github.com/openinfra/network/protocol/generated/go/queue/v1"
)

// heightHead is a finalized head whose height the test moves.
type heightHead struct{ h *uint64 }

func (c heightHead) Queue(_, _ [32]byte) (queueregistry.Record, error) {
	return queueregistry.Record{}, errors.New("not used by the replica tests")
}

func (c heightHead) FinalizedHeight() (uint64, error) { return *c.h, nil }

// startReplica starts one loopback node that admits the given producers. Its
// admission is set far in the future, so renewal (tested in the registry) does
// not run here. The node reads its height from h.
func startReplica(t *testing.T, consumer, genesis, provider [32]byte, producers [][]byte, h *uint64) string {
	t.Helper()
	dir := t.TempDir()
	store, err := queuestore.Open(queuestore.Config{
		Enabled: true, Dir: filepath.Join(dir, "store"), Now: time.Now,
		BlockHeight: func() uint64 { return *h },
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(store.Close)
	node, err := queuenode.New(queuenode.Config{MaxQueueBytes: 1 << 30, MaxTotalBytes: 8 << 30,
		Enabled: true, ListenAddr: "127.0.0.1:0", Store: store, Leases: queueLeases{consumer: consumer},
		Genesis: genesis, Provider: provider, ReplayDir: filepath.Join(dir, "replay"),
		Admissions: testAdmissions{admitted: &queueregistry.Admitted{
			AdmittedAt: 1 << 62,
			Policy: tenantclient.QueuePolicy{ReplicationFactor: 3, WriteQuorum: 2, RetentionDays: 14, MaxReceives: 3, MaxBytes: 2 << 20,
				Owner: [32]byte{1}, Producers: producers, Consumers: [][32]byte{consumer}},
		}},
		Registry: heightHead{h: h},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := node.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = node.Close() })
	return node.Addr()
}

// replicaTest is one replica of the test policy.
type replicaTest struct {
	addr        string
	providerHex string
	provider    [32]byte
	height      *uint64
	flags       queueFlags
}

// recoverFixture is a wallet, its composite producer key, and three replicas
// that admit it. The consumer is the wallet's account.
type recoverFixture struct {
	wallet   string
	queueID  []byte
	genesis  [32]byte
	reps     []replicaTest
	statePth string
	// chainURL is a chain with this genesis and no keys: the account signs as its wallet key, and a resend reads it.
	chainURL string
}

func newRecoverFixture(t *testing.T) *recoverFixture {
	t.Helper()
	dir := t.TempDir()
	seed := make([]byte, 32)
	for i := range seed {
		seed[i] = byte(i + 11)
	}
	wallet := filepath.Join(dir, "producer.seed")
	if err := os.WriteFile(wallet, seed, 0o600); err != nil {
		t.Fatal(err)
	}
	var consumer [32]byte
	copy(consumer[:], ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey))
	ck, err := loadWalletComposite(wallet)
	if err != nil {
		t.Fatal(err)
	}
	f := &recoverFixture{wallet: wallet, queueID: []byte("orders-live"), genesis: [32]byte{1, 2, 3}}
	f.statePth = wallet + ".queue-" + hex.EncodeToString(f.queueID) + ".state"
	chain := httptest.NewServer(&chainFake{kv: map[string]string{}, gen: "0x" + hex.EncodeToString(f.genesis[:])})
	t.Cleanup(chain.Close)
	f.chainURL = chain.URL
	for i := byte(1); i <= 3; i++ {
		var provider [32]byte
		provider[0] = 0xA0 + i
		h := uint64(100)
		addr := startReplica(t, consumer, f.genesis, provider, [][]byte{ck.PublicKey()}, &h)
		f.reps = append(f.reps, replicaTest{addr: addr, providerHex: hex.EncodeToString(provider[:]), provider: provider, height: &h,
			flags: queueFlags{wallet: wallet, agent: addr, genesisHex: hex.EncodeToString(f.genesis[:]),
				providerHex: hex.EncodeToString(provider[:]), leaseID: 7, queueID: "orders-live", ttl: 5 * time.Minute}})
	}
	return f
}

// setHeight moves every replica's finalized height.
func (f *recoverFixture) setHeight(h uint64) {
	for i := range f.reps {
		*f.reps[i].height = h
	}
}

// transportTo sends the pending bytes to one replica. With lost set, the
// replica stores the entry but the reply is dropped.
func transportTo(rep replicaTest, lost bool) func(context.Context, *queuev1.AppendRequest) (string, error) {
	return func(_ context.Context, req *queuev1.AppendRequest) (string, error) {
		var resp queuev1.AppendResponse
		f := rep.flags
		if err := callQueue(&f, "Append", req, &resp); err != nil {
			return "", err
		}
		if lost {
			return "", errors.New("reply lost")
		}
		return resp.Result, nil
	}
}

// pendingAt makes a pending entry at sequence 1 in the given state file, with
// the given transport and payload. Its deadline is 500.
func pendingAt(t *testing.T, state string, wallet string, queueID []byte, transport func(context.Context, *queuev1.AppendRequest) (string, error), payload string) {
	t.Helper()
	ck, err := loadWalletComposite(wallet)
	if err != nil {
		t.Fatal(err)
	}
	pk, _, err := hybridkem.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	seal := func(p [32]byte, seq uint64) ([]byte, [32]byte, error) {
		return queuepayload.Seal(pk, queueID, p, seq, []byte(payload))
	}
	_, _, _ = sendEntry(context.Background(), state, ck, queueID, nil, 500, seal, transport)
}

// recoverArgs is the recover command line: the flags name only addresses, and
// the replica list and quorum come from the policy loader.
func (f *recoverFixture) recoverArgs(addrs []replicaTest) []string {
	args := []string{"--wallet", f.wallet, "--queue-id-hex", hex.EncodeToString(f.queueID),
		"--genesis-hex", hex.EncodeToString(f.genesis[:]), "--lease-id", "7",
		"--bundle", "unused.json", "--chain-rpc", f.chainURL}
	for _, r := range addrs {
		args = append(args, "--replica", r.providerHex+"@"+r.addr)
	}
	return args
}

// policyOf is the policy the fixture's bundle would confirm: the three replicas and quorum w.
func (f *recoverFixture) policyOf(w int) recoverPolicy {
	ids := make([][32]byte, 0, len(f.reps))
	for _, r := range f.reps {
		ids = append(ids, r.provider)
	}
	return recoverPolicy{replicas: ids, quorum: w}
}

// runWith runs the recover command with the given policy and addresses.
func (f *recoverFixture) runWith(pol recoverPolicy, addrs []replicaTest) (string, error) {
	prev := recoverPolicyLoader
	recoverPolicyLoader = func(string, string, string, []byte) (recoverPolicy, error) { return pol, nil }
	defer func() { recoverPolicyLoader = prev }()
	var out strings.Builder
	err := runQueueRecover(f.recoverArgs(addrs), &out)
	return out.String(), err
}

func (f *recoverFixture) recover(w int) (string, error) {
	return f.runWith(f.policyOf(w), f.reps)
}

func (f *recoverFixture) pendingState(t *testing.T) producerState {
	t.Helper()
	st, err := loadProducerState(f.statePth)
	if err != nil {
		t.Fatal(err)
	}
	return st
}

// Three replicas: one stores, the others answer nothing before the deadline.
// The client resends the same bytes; once a write quorum holds it, it is sent.
func TestRecoverResendsThenClearsOnAQuorum(t *testing.T) {
	f := newRecoverFixture(t)
	pendingAt(t, f.statePth, f.wallet, f.queueID, transportTo(f.reps[0], true), "order #1")
	if f.pendingState(t).Pending == nil {
		t.Fatal("the lost reply must leave the entry pending")
	}
	out, err := f.recover(3)
	if err != nil {
		t.Fatalf("recover: %v\n%s", err, out)
	}
	if !strings.Contains(out, "sent: sequence 1") {
		t.Fatalf("output = %q", out)
	}
	st := f.pendingState(t)
	if st.Pending != nil || st.Sequence != 1 {
		t.Fatalf("state after sent = %+v", st)
	}
}

// Held by two of three after the deadline: under quorum, never sent, never abandoned.
func TestRecoverRefusesUnderQuorumAfterTheDeadline(t *testing.T) {
	f := newRecoverFixture(t)
	both := func(_ context.Context, req *queuev1.AppendRequest) (string, error) {
		for _, r := range f.reps[:2] {
			var resp queuev1.AppendResponse
			rf := r.flags
			if err := callQueue(&rf, "Append", req, &resp); err != nil {
				return "", err
			}
		}
		return "", errors.New("reply lost")
	}
	pendingAt(t, f.statePth, f.wallet, f.queueID, both, "order #1")
	f.setHeight(600)
	out, err := f.recover(3)
	if err == nil || !strings.Contains(err.Error(), "under-quorum") {
		t.Fatalf("want an under-quorum refusal, got %v\n%s", err, out)
	}
	st := f.pendingState(t)
	if st.Pending == nil || len(st.Abandoned) != 0 {
		t.Fatalf("under quorum must keep the entry pending and not abandon it: %+v", st)
	}
}

// Nothing holds the entry and every replica is past the deadline: abandon, keeping the bytes.
// neverSent is a transport that no replica accepts: the entry stays pending.
var neverSent = func(context.Context, *queuev1.AppendRequest) (string, error) { return "", errors.New("never sent") }

// QR2: when no replica accepts and the deadline has passed everywhere, the
// command refuses to abandon. It changes nothing: the entry stays pending.
func TestRecoverRefusesToAbandon(t *testing.T) {
	f := newRecoverFixture(t)
	none := func(context.Context, *queuev1.AppendRequest) (string, error) { return "", errors.New("never sent") }
	pendingAt(t, f.statePth, f.wallet, f.queueID, none, "order #1")
	f.setHeight(600)
	out, err := f.recover(2)
	if err == nil || !strings.Contains(err.Error(), "abandon is switched off") {
		t.Fatalf("want an abandon refusal, got %v\n%s", err, out)
	}
	st := f.pendingState(t)
	if st.Pending == nil || len(st.Abandoned) != 0 || st.Sequence != 0 {
		t.Fatalf("state after the refusal = %+v", st)
	}
}

// QR1: the replica list and quorum come from the policy. A flag list that is
// short, repeats a replica or names a stranger is refused before any query.
func TestRecoverTakesTheReplicaListFromThePolicyOnly(t *testing.T) {
	f := newRecoverFixture(t)
	pendingAt(t, f.statePth, f.wallet, f.queueID, neverSent, "order #1")
	cases := map[string][]replicaTest{
		"two of three addresses":  f.reps[:2],
		"one replica named twice": {f.reps[0], f.reps[0], f.reps[1]},
		"a stranger named": {f.reps[0], f.reps[1], {addr: f.reps[2].addr, providerHex: strings.Repeat("ee", 32),
			provider: [32]byte{0xee}}},
	}
	for name, addrs := range cases {
		out, err := f.runWith(f.policyOf(2), addrs)
		if err == nil || !strings.Contains(err.Error(), "refusing") {
			t.Errorf("%s: want a refusal, got %v\n%s", name, err, out)
		}
	}
	if f.pendingState(t).Pending == nil {
		t.Fatal("a refused command must leave the entry pending")
	}
}

// QR1: the policy has to be confirmed by the finalized chain. Without it, nothing runs.
func TestRecoverRefusesWithoutAConfirmedBundle(t *testing.T) {
	f := newRecoverFixture(t)
	pendingAt(t, f.statePth, f.wallet, f.queueID, neverSent, "order #1")
	var out strings.Builder
	args := []string{"--wallet", f.wallet, "--queue-id-hex", hex.EncodeToString(f.queueID),
		"--genesis-hex", hex.EncodeToString(f.genesis[:]), "--lease-id", "7",
		"--bundle", filepath.Join(t.TempDir(), "missing.json"), "--chain-rpc", "http://127.0.0.1:1"}
	if err := runQueueRecover(args, &out); err == nil || !strings.Contains(err.Error(), "not confirmed") {
		t.Fatalf("want a refusal without a confirmed bundle, got %v", err)
	}
	if f.pendingState(t).Pending == nil {
		t.Fatal("a refused command must leave the entry pending")
	}
}

// QR-low: the default lifetime leaves room under the node's 300-second maximum
// for clock difference.
func TestDefaultRecoverTTLLeavesClockSkew(t *testing.T) {
	if defaultRecoverTTL > (queuequery.MaxLifetimeSeconds-60)*time.Second {
		t.Fatalf("default ttl %v leaves under a minute of clock skew margin", defaultRecoverTTL)
	}
}

// One replica holds another entry at the same sequence: a fork. Stop; change nothing.
func TestRecoverStopsAtAFork(t *testing.T) {
	f := newRecoverFixture(t)
	pendingAt(t, f.statePth, f.wallet, f.queueID, transportTo(f.reps[0], true), "order A")
	other := filepath.Join(t.TempDir(), "other.state")
	pendingAt(t, other, f.wallet, f.queueID, transportTo(f.reps[1], false), "order B")
	out, err := f.recover(2)
	if err == nil || !strings.Contains(err.Error(), "fork") {
		t.Fatalf("want a fork refusal, got %v\n%s", err, out)
	}
	if f.pendingState(t).Pending == nil {
		t.Fatal("a fork must leave the entry pending")
	}
}

// A replica that does not answer keeps the client refusing, and it is named.
func TestRecoverNamesASilentReplica(t *testing.T) {
	f := newRecoverFixture(t)
	pendingAt(t, f.statePth, f.wallet, f.queueID, transportTo(f.reps[0], true), "order #1")
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	dead := ln.Addr().String()
	ln.Close()
	f.reps[2].addr = dead
	out, err := f.recover(3)
	if err == nil || !strings.Contains(err.Error(), f.reps[2].providerHex) {
		t.Fatalf("want a refusal naming the silent replica, got %v\n%s", err, out)
	}
	if f.pendingState(t).Pending == nil {
		t.Fatal("a silent replica must leave the entry pending")
	}
}
