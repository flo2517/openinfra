package gateway

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/openinfra/network/internal/challengeframe"
	"github.com/openinfra/network/internal/compositesig"
	"github.com/openinfra/network/internal/providerkey"
)

// fakeAgent answers statement requests and challenges on separate connections, as the relay does.
type fakeAgent struct {
	ln         net.Listener
	statement  []byte
	answerKey  *compositesig.PrivateKey
	gatewayKey ed25519.PublicKey
	statements atomic.Int32
	lease      uint64
	c          Challenge
}

func startFakeAgent(t *testing.T, a *fakeAgent) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	a.ln = ln
	a.c.Address = ln.Addr().String()
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go a.serve(conn)
		}
	}()
	return a.c.Address
}

func (a *fakeAgent) serve(conn net.Conn) {
	defer conn.Close()
	var k [1]byte
	if _, err := io.ReadFull(conn, k[:]); err != nil {
		return
	}
	switch k[0] {
	case challengeframe.StatementKind:
		a.statements.Add(1)
		req, err := challengeframe.ReadStatementRequestAfterKind(conn)
		if err != nil || !challengeframe.VerifyStatementRequest(a.gatewayKey, req) {
			_, _ = conn.Write([]byte{0, 0})
			return
		}
		reply, _ := challengeframe.EncodeStatementReply(a.statement)
		_, _ = conn.Write(reply)
	case challengeframe.Kind:
		if _, err := challengeframe.ReadAfterKind(conn); err != nil {
			return
		}
		ans, err := Answer(a.answerKey, map[uint64]string{a.lease: a.c.Address}, a.c.Genesis, a.c.Account, a.c)
		if err != nil {
			return
		}
		out := make([]byte, 2, 2+len(ans))
		binary.BigEndian.PutUint16(out, uint16(len(ans)))
		_, _ = conn.Write(append(out, ans...))
	}
}

// keyPair is one provider composite key: its statement, its public key and its fingerprint.
type keyPair struct {
	stmt []byte
	pub  []byte
	fp   [32]byte
	priv *compositesig.PrivateKey
	ed   [32]byte
}

// probeAccount is the account testChallenge names; the fixtures' statements are made for it, at counter 0.
var probeAccount = [32]byte{2}

func makeKey(t *testing.T, seed []byte, genesis [32]byte) keyPair {
	t.Helper()
	priv, err := compositesig.NewPrivateKey(compositesig.Composite65, seed)
	if err != nil {
		t.Fatal(err)
	}
	st, err := providerkey.SignV2(priv, genesis, probeAccount, 0)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := providerkey.EncodeV2(st)
	if err != nil {
		t.Fatal(err)
	}
	pub := priv.PublicKey()
	return keyPair{stmt: raw, pub: pub, fp: Fingerprint(pub), priv: priv, ed: st.Ed25519}
}

var (
	seedA = bytes.Repeat([]byte{7}, 64)
	seedB = append(bytes.Repeat([]byte{7}, 32), bytes.Repeat([]byte{8}, 32)...) // same Ed25519 half, other ML-DSA half
	seedC = append(bytes.Repeat([]byte{7}, 32), bytes.Repeat([]byte{9}, 32)...)
)

// probeHarness wires a prober with a fake Agent, a pin file and a clock the test moves.
type probeHarness struct {
	p        *Prober
	agent    *fakeAgent
	addr     string
	c        Challenge
	tr       Transport
	clock    time.Time
	replaced atomic.Int32
	pinPath  string
}

func newProbeHarness(t *testing.T, serve keyPair, answer *compositesig.PrivateKey, lease uint64) *probeHarness {
	t.Helper()
	tr := testTransport(t)
	c := testChallenge(t, "", lease)
	h := &probeHarness{tr: tr, c: c, clock: time.Unix(1_800_000_000, 0), pinPath: filepath.Join(t.TempDir(), "pins.json")}
	h.agent = &fakeAgent{statement: serve.stmt, answerKey: answer, gatewayKey: tr.Key.Public().(ed25519.PublicKey), lease: lease, c: c}
	h.addr = startFakeAgent(t, h.agent)
	h.c.Address = h.addr
	h.agent.c = h.c
	h.p = NewProber(func() time.Time { return h.clock }, true, OwnSet{})
	h.p.SetTransport(tr)
	h.p.SetStatementPin(h.pinPath)
	h.p.SetOnReplace(func([32]byte) { h.replaced.Add(1) })
	return h
}

// target is the route target the signed record names: the chain's current Ed25519 key and the record's fingerprint.
func (h *probeHarness) target(chain []byte, fp [32]byte) Target {
	return Target{Endpoint: h.addr, Account: h.c.Account, Genesis: h.c.Genesis, Key: chain, Fingerprint: fp}
}

func (h *probeHarness) probe(t *testing.T, chain []byte, fp [32]byte) error {
	t.Helper()
	h.p.state = map[string]*backoff{}
	h.p.hosts = map[string]*backoff{}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return h.p.ProbeTarget(ctx, h.target(chain, fp), h.c)
}

func (h *probeHarness) pinned(t *testing.T) ([]byte, bool) {
	t.Helper()
	pub, _, ok, err := h.p.pins.Pinned(h.c.Genesis, h.c.Account)
	if err != nil {
		t.Fatal(err)
	}
	return pub, ok
}

func TestTheFirstProofPinsAndACachedPinFetchesNothing(t *testing.T) {
	var genesis [32]byte
	genesis[0] = 1 // the genesis testChallenge names
	a := makeKey(t, seedA, genesis)
	h := newProbeHarness(t, a, a.priv, 9)
	chain := a.ed[:]
	if err := h.probe(t, chain, a.fp); err != nil {
		t.Fatalf("the first proof must pass: %v", err)
	}
	if got, ok := h.pinned(t); !ok || !bytes.Equal(got, a.pub) {
		t.Fatal("the key must be pinned after its proof succeeds")
	}
	if h.agent.statements.Load() != 1 {
		t.Fatalf("the first probe fetches the statement once, got %d", h.agent.statements.Load())
	}
	before := h.agent.statements.Load()
	if err := h.probe(t, chain, a.fp); err != nil {
		t.Fatalf("a probe with a cached pin must pass: %v", err)
	}
	if h.agent.statements.Load() != before {
		t.Fatal("a cached pin must not fetch")
	}
}

func TestAStatementWhoseKeyDoesNotMatchTheRecordIsRefusedAndPinsNothing(t *testing.T) {
	var genesis [32]byte
	genesis[0] = 1 // the genesis testChallenge names
	a := makeKey(t, seedA, genesis)
	h := newProbeHarness(t, a, a.priv, 9)
	var wrong [32]byte
	wrong[0] = 1
	if err := h.probe(t, a.ed[:], wrong); !errors.Is(err, ErrProofRefused) {
		t.Fatalf("a fingerprint that does not match must be refused, got %v", err)
	}
	if _, ok := h.pinned(t); ok {
		t.Fatal("nothing may be pinned on a refused statement")
	}
}

// A statement served once and an answer under its own key that fails must not pin the statement's key.
func TestAFailedFirstProofPinsNothing(t *testing.T) {
	var genesis [32]byte
	genesis[0] = 1 // the genesis testChallenge names
	served := makeKey(t, seedA, genesis)
	other := makeKey(t, seedB, genesis)
	h := newProbeHarness(t, served, other.priv, 9) // answers under B, statement is A
	if err := h.probe(t, served.ed[:], served.fp); err == nil {
		t.Fatal("an answer that does not verify under the statement's key must fail")
	}
	if _, ok := h.pinned(t); ok {
		t.Fatal("a key is pinned only after its proof succeeds")
	}
}

func TestAChangedChainKeyWithNoPinFetchesFreshAndAMismatchFails(t *testing.T) {
	var genesis [32]byte
	genesis[0] = 1 // the genesis testChallenge names
	a := makeKey(t, seedA, genesis)
	h := newProbeHarness(t, a, a.priv, 9)
	if err := h.probe(t, a.ed[:], a.fp); err != nil {
		t.Fatalf("pin the first key: %v", err)
	}
	var rotated [32]byte
	rotated[0] = 0x42
	before := h.agent.statements.Load()
	if err := h.probe(t, rotated[:], a.fp); err == nil {
		t.Fatal("a statement whose Ed25519 half is not the chain's current key must fail")
	}
	if h.agent.statements.Load() != before+1 {
		t.Fatal("a rotated chain key with no pin for it must fetch once")
	}
}

// A reinstalled Agent with a new ML-DSA half is reachable again once its new proof succeeds,
// the pin is replaced, and the provider's leases are closed for the reopen.
func TestAReinstalledAgentIsReachableAgainAndItsPinIsReplaced(t *testing.T) {
	var genesis [32]byte
	genesis[0] = 1 // the genesis testChallenge names
	a := makeKey(t, seedA, genesis)
	h := newProbeHarness(t, a, a.priv, 9)
	if err := h.probe(t, a.ed[:], a.fp); err != nil {
		t.Fatalf("pin the first key: %v", err)
	}
	b := makeKey(t, seedB, genesis)
	h.agent.statement = b.stmt
	h.agent.answerKey = b.priv
	h.clock = h.clock.Add(ReplaceWindow)
	if err := h.probe(t, a.ed[:], b.fp); err != nil {
		t.Fatalf("the reinstalled Agent must be reachable again: %v", err)
	}
	if got, ok := h.pinned(t); !ok || !bytes.Equal(got, b.pub) {
		t.Fatal("the pin must be replaced by the new key")
	}
	if h.replaced.Load() != 1 {
		t.Fatalf("the replacement must close the provider's leases once, got %d", h.replaced.Load())
	}
}

// At most one replacement per window; the lease stays closed until the window ends.
func TestASecondReplacementInsideTheWindowKeepsTheLeaseClosed(t *testing.T) {
	var genesis [32]byte
	genesis[0] = 1 // the genesis testChallenge names
	a := makeKey(t, seedA, genesis)
	h := newProbeHarness(t, a, a.priv, 9)
	if err := h.probe(t, a.ed[:], a.fp); err != nil {
		t.Fatal(err)
	}
	b := makeKey(t, seedB, genesis)
	h.agent.statement, h.agent.answerKey = b.stmt, b.priv
	h.clock = h.clock.Add(ReplaceWindow)
	if err := h.probe(t, a.ed[:], b.fp); err != nil {
		t.Fatal(err)
	}
	c := makeKey(t, seedC, genesis)
	h.agent.statement, h.agent.answerKey = c.stmt, c.priv
	if err := h.probe(t, a.ed[:], c.fp); !errors.Is(err, ErrReplaceLimited) {
		t.Fatalf("a second replacement inside the window must stay closed, got %v", err)
	}
	if got, _ := h.pinned(t); !bytes.Equal(got, b.pub) {
		t.Fatal("a refused replacement must keep the pin")
	}
	h.clock = h.clock.Add(ReplaceWindow)
	if err := h.probe(t, a.ed[:], c.fp); err != nil {
		t.Fatalf("after the window the lease is proved again: %v", err)
	}
}

// A failed answer under a pin with the SAME fresh key stands; a false statement never replaces the pin.
func TestAFalseStatementNeverReplacesThePin(t *testing.T) {
	var genesis [32]byte
	genesis[0] = 1 // the genesis testChallenge names
	a := makeKey(t, seedA, genesis)
	h := newProbeHarness(t, a, a.priv, 9)
	if err := h.probe(t, a.ed[:], a.fp); err != nil {
		t.Fatal(err)
	}
	// A statement of another key, with a record that names it, answered by a third key the statement does not
	// name: the proof fails, and the pin stays. (A holder of the Ed25519 key who also makes the statement's
	// ML-DSA key can prove it: that is the exposure ADR-069 accepts, and it is not tested as false here.)
	b := makeKey(t, seedB, genesis)
	c := makeKey(t, seedC, genesis)
	h.agent.statement = b.stmt
	h.agent.answerKey = c.priv
	h.clock = h.clock.Add(ReplaceWindow)
	if err := h.probe(t, a.ed[:], b.fp); err == nil {
		t.Fatal("an answer that does not verify under the fresh statement's key must fail")
	}
	if got, _ := h.pinned(t); !bytes.Equal(got, a.pub) {
		t.Fatal("a false statement must never replace the pin")
	}
	if h.replaced.Load() != 0 {
		t.Fatal("no lease may be closed by a proof that failed")
	}
}

// A dial that fails does not spend a second dial by rechecking.
func TestADialErrorIsNotRechecked(t *testing.T) {
	var genesis [32]byte
	genesis[0] = 1 // the genesis testChallenge names
	a := makeKey(t, seedA, genesis)
	h := newProbeHarness(t, a, a.priv, 9)
	if err := h.probe(t, a.ed[:], a.fp); err != nil {
		t.Fatal(err)
	}
	h.agent.ln.Close()
	before := h.agent.statements.Load()
	if err := h.probe(t, a.ed[:], a.fp); err == nil {
		t.Fatal("a dead endpoint must fail the probe")
	}
	if h.agent.statements.Load() != before {
		t.Fatal("a dial or silence must not cause a fetch")
	}
}

func TestAProbeWithoutAPinPathRefusesTheEd25519KeyAlone(t *testing.T) {
	tr := testTransport(t)
	c := testChallenge(t, "127.0.0.1:1", 9)
	p := NewProber(time.Now, true, OwnSet{})
	p.SetTransport(tr)
	var chain [32]byte
	chain[0] = 1
	fp := [32]byte{1}
	if err := p.ProbeTarget(context.Background(), Target{Endpoint: c.Address, Key: chain[:], Fingerprint: fp}, c); !errors.Is(err, ErrNoStatementPin) {
		t.Fatalf("no pin path must refuse, got %v", err)
	}
}

// A record that names another key than the pinned one is not proved with the pin,
// even when the Agent answers with the pinned key. The fresh statement must hash to the record's fingerprint.
func TestARecordNamingAnotherKeyIsNotProvedWithThePin(t *testing.T) {
	var genesis [32]byte
	genesis[0] = 1
	a := makeKey(t, seedA, genesis)
	h := newProbeHarness(t, a, a.priv, 9)
	if err := h.probe(t, a.ed[:], a.fp); err != nil {
		t.Fatal(err)
	}
	b := makeKey(t, seedB, genesis)
	// The record names B, the Agent serves and answers with A (the pinned key).
	err := h.probe(t, a.ed[:], b.fp)
	if !errors.Is(err, ErrFingerprintMismatch) {
		t.Fatalf("a record naming another key must not pass with the pinned key, got %v", err)
	}
	if got, _ := h.pinned(t); !bytes.Equal(got, a.pub) {
		t.Fatal("the pin must be kept")
	}
}
