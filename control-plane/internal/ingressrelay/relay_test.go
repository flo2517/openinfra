package ingressrelay

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"sync/atomic"
	"testing"
	"time"
)

type vectorFile struct {
	Inputs struct {
		GenesisHex         string `json:"genesis_hex"`
		GatewayAccountHex  string `json:"gateway_account_hex"`
		ProviderAccountHex string `json:"provider_account_hex"`
		TransportPublicHex string `json:"transport_public_hex"`
		Lease              uint64 `json:"lease"`
		HostPort           string `json:"host_port"`
		ContainerPort      uint16 `json:"container_port"`
		DeclarationDigest  string `json:"declaration_digest_hex"`
		NonceHex           string `json:"nonce_hex"`
	} `json:"inputs"`
	OpeningHex   string `json:"opening_hex"`
	MessageHex   string `json:"message_hex"`
	SignatureHex string `json:"signature_hex"`
	Refusals     []struct {
		Name         string `json:"name"`
		MessageHex   string `json:"message_hex"`
		SignatureHex string `json:"signature_hex"`
		RefusedBy    string `json:"refused_by"`
	} `json:"refusals"`
	MalformedOpenings []struct {
		Name       string `json:"name"`
		OpeningHex string `json:"opening_hex"`
	} `json:"malformed_openings"`
}

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func hex32Of(t *testing.T, s string) [32]byte {
	t.Helper()
	var out [32]byte
	copy(out[:], mustHex(t, s))
	return out
}

func loadVectors(t *testing.T) vectorFile {
	t.Helper()
	raw, err := os.ReadFile("../../../docs/adr/069-amendment-5-vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var v vectorFile
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	return v
}

// The shared vectors: the layout the amendment states, byte for byte, and the signature.
func TestTheVectorsReproduceTheMessageAndTheSignature(t *testing.T) {
	v := loadVectors(t)
	in := v.Inputs
	nonce := hex32Of(t, in.NonceHex)
	msg, err := Message(hex32Of(t, in.GenesisHex), hex32Of(t, in.GatewayAccountHex), hex32Of(t, in.ProviderAccountHex),
		in.Lease, in.HostPort, in.ContainerPort, hex32Of(t, in.DeclarationDigest), nonce)
	if err != nil {
		t.Fatal(err)
	}
	if hex.EncodeToString(msg) != v.MessageHex {
		t.Fatalf("message bytes differ from the vectors")
	}
	if !VerifyGateway(ed25519.PublicKey(mustHex(t, in.TransportPublicHex)), msg, mustHex(t, v.SignatureHex)) {
		t.Fatal("the vector signature does not verify")
	}
	o, err := ParseOpening(mustHex(t, v.OpeningHex))
	if err != nil {
		t.Fatal(err)
	}
	if o.Lease != in.Lease || o.Gateway != hex32Of(t, in.GatewayAccountHex) || o.Digest != hex32Of(t, in.DeclarationDigest) {
		t.Fatalf("the opening parses to other fields: %+v", o)
	}
}

func TestEveryRefusalVectorIsRefused(t *testing.T) {
	v := loadVectors(t)
	pub := ed25519.PublicKey(mustHex(t, v.Inputs.TransportPublicHex))
	for _, r := range v.Refusals {
		msg := mustHex(t, r.MessageHex)
		sig := mustHex(t, r.SignatureHex)
		if r.RefusedBy == "format" {
			// A format refusal: the message's host_port length must not match, or be out of bounds.
			if err := checkHostPortField(msg); err == nil {
				t.Errorf("%s: a malformed host_port was accepted", r.Name)
			}
			continue
		}
		if VerifyGateway(pub, msg, sig) {
			t.Errorf("%s: a refused signature verified", r.Name)
		}
	}
	for _, m := range v.MalformedOpenings {
		if _, err := ParseOpening(mustHex(t, m.OpeningHex)); err == nil {
			t.Errorf("%s: the opening was parsed", m.Name)
		}
	}
}

// checkHostPortField reads the u16 length after the lease and checks it against the bytes that follow the
// fixed part, as the message layout states.
func checkHostPortField(msg []byte) error {
	fixed := len(Domain) + 32 + 32 + 32 + 8
	if len(msg) < fixed+2 {
		return ErrMalformed
	}
	n := int(msg[fixed]) | int(msg[fixed+1])<<8
	if n == 0 || n > MaxHostPort || fixed+2+n+2+32+32 != len(msg) {
		return ErrMalformed
	}
	return nil
}

// ---- a running relay with a container that counts what it receives ----

type container struct {
	ln       net.Listener
	accepted atomic.Int64
	received atomic.Int64
}

func startEcho(t *testing.T) *container {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	c := &container{ln: ln}
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			c.accepted.Add(1)
			go func(cn net.Conn) {
				defer cn.Close()
				buf := make([]byte, 4096)
				for {
					n, err := cn.Read(buf)
					if n > 0 {
						c.received.Add(int64(n))
						cn.Write(buf[:n])
					}
					if err != nil {
						return
					}
				}
			}(conn)
		}
	}()
	t.Cleanup(func() { ln.Close() })
	return c
}

type allow struct{ ok bool }

func (a allow) Check(context.Context, uint64, string, string) (bool, error) { return a.ok, nil }

type harness struct {
	relay    *Relay
	addr     string
	key      ed25519.PrivateKey
	pub      ed25519.PublicKey
	gateway  [32]byte
	provider [32]byte
	genesis  [32]byte
	digest   [32]byte
	cont     *container
	port     int // the port the harness's own listener has: the line of lease 1 is published on it
}

func newHarness(t *testing.T, checker Checker) *harness {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	h := &harness{key: priv, pub: pub, cont: startEcho(t)}
	rand.Read(h.gateway[:])
	rand.Read(h.provider[:])
	rand.Read(h.genesis[:])
	rand.Read(h.digest[:])
	lim := DefaultLimits()
	h.relay = New(lim, checker)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	h.addr = ln.Addr().String()
	h.port = ln.Addr().(*net.TCPAddr).Port
	go h.relay.Serve(context.Background(), ln)
	t.Cleanup(func() { ln.Close(); h.relay.CloseAll() })
	if err := h.relay.SetLine(h.line(1)); err != nil {
		t.Fatal(err)
	}
	return h
}

// hostPort is the published address of the harness's own listener, as its line names it.
func (h *harness) hostPort() string {
	return fmt.Sprintf("127.0.0.1:%d", h.port)
}

func (h *harness) line(lease uint64) Line {
	return Line{
		Lease: lease, HostPort: fmt.Sprintf("127.0.0.1:%d", h.port), Container: h.cont.ln.Addr().String(), ContainerID: "c1",
		ContainerPort: 8080, Genesis: h.genesis, Provider: h.provider, Gateway: h.gateway,
		GatewayKey: h.pub, Digest: h.digest, Expires: time.Now().Unix() + 3600,
	}
}

func (h *harness) opening(lease uint64, gw, digest [32]byte) []byte {
	b := []byte{OpeningKind}
	b = append(b, byte(lease), byte(lease>>8), byte(lease>>16), byte(lease>>24), byte(lease>>32), byte(lease>>40), byte(lease>>48), byte(lease>>56))
	b = append(b, gw[:]...)
	b = append(b, digest[:]...)
	return b
}

// dialAndHandshake opens a connection, reads the relay's nonce and signs it for hostPort and C.
func (h *harness) dialAndHandshake(t *testing.T, lease uint64, hostPort string, cport uint16) (net.Conn, error) {
	t.Helper()
	return h.dialAndHandshakeAt(t, h.addr, lease, hostPort, cport)
}

// dialAndHandshakeAt is dialAndHandshake on the address of a port other than the harness's own.
func (h *harness) dialAndHandshakeAt(t *testing.T, addr string, lease uint64, hostPort string, cport uint16) (net.Conn, error) {
	t.Helper()
	c, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		return nil, err
	}
	if _, err := c.Write(h.opening(lease, h.gateway, h.digest)); err != nil {
		c.Close()
		return nil, err
	}
	nonce := make([]byte, NonceSize)
	if _, err := io.ReadFull(c, nonce); err != nil {
		c.Close()
		return nil, err
	}
	var n32 [32]byte
	copy(n32[:], nonce)
	msg, _ := Message(h.genesis, h.gateway, h.provider, lease, hostPort, cport, h.digest, n32)
	if _, err := c.Write(ed25519.Sign(h.key, msg)); err != nil {
		c.Close()
		return nil, err
	}
	return c, nil
}

func echoRoundTrip(t *testing.T, c net.Conn, payload string) {
	t.Helper()
	c.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := c.Write([]byte(payload)); err != nil {
		t.Fatalf("write: %v", err)
	}
	got := make([]byte, len(payload))
	if _, err := io.ReadFull(c, got); err != nil {
		t.Fatalf("read: %v", err)
	}
	if string(got) != payload {
		t.Fatalf("echo %q, want %q", got, payload)
	}
}

func isClosed(c net.Conn) bool {
	c.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 1)
	_, err := c.Read(buf)
	return err != nil && !isTimeout(err)
}

func isTimeout(err error) bool {
	ne, ok := err.(net.Error)
	return ok && ne.Timeout()
}

func TestAVerifiedOpeningForwardsTheBytesOnce(t *testing.T) {
	h := newHarness(t, allow{ok: true})
	c, err := h.dialAndHandshake(t, 1, h.hostPort(), 8080)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	echoRoundTrip(t, c, "hello, tenant")
	if h.cont.received.Load() != int64(len("hello, tenant")) {
		t.Fatalf("the container received %d bytes", h.cont.received.Load())
	}
}

func TestAnUnknownDigestGetsNoNonceAndNoConnection(t *testing.T) {
	h := newHarness(t, allow{ok: true})
	c, _ := net.DialTimeout("tcp", h.addr, 2*time.Second)
	defer c.Close()
	var other [32]byte
	other[0] = 1
	c.Write(h.opening(1, h.gateway, other))
	c.SetReadDeadline(time.Now().Add(2 * time.Second))
	nonce := make([]byte, NonceSize)
	if n, _ := io.ReadFull(c, nonce); n == NonceSize {
		t.Fatal("a nonce was sent for an unknown digest")
	}
	if h.cont.accepted.Load() != 0 {
		t.Fatal("the container was contacted for an unknown digest")
	}
}

func TestAWrongSignatureForwardsNothing(t *testing.T) {
	h := newHarness(t, allow{ok: true})
	c, err := h.dialAndHandshake(t, 1, "192.0.2.99:40001", 8080) // signed for another address
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.Write([]byte("secret"))
	if !isClosed(c) {
		t.Fatal("a connection with a wrong signature stayed open")
	}
	if h.cont.accepted.Load() != 0 || h.cont.received.Load() != 0 {
		t.Fatal("the container was reached with a wrong signature")
	}
}

func TestAFailedContainerCheckForwardsNothing(t *testing.T) {
	h := newHarness(t, allow{ok: false})
	c, err := h.dialAndHandshake(t, 1, h.hostPort(), 8080)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.Write([]byte("secret"))
	if !isClosed(c) {
		t.Fatal("a connection that failed the container check stayed open")
	}
	if h.cont.received.Load() != 0 {
		t.Fatalf("%d bytes reached the container before the check passed", h.cont.received.Load())
	}
}

func TestAProofIsClosedBecauseTheRelayDoesNotAnswerProofsYet(t *testing.T) {
	h := newHarness(t, allow{ok: true})
	c, _ := net.DialTimeout("tcp", h.addr, 2*time.Second)
	defer c.Close()
	b := h.opening(1, h.gateway, h.digest)
	b[0] = ProofKind
	c.Write(b)
	if !isClosed(c) {
		t.Fatal("a proof was answered")
	}
}

func TestRemovingALineClosesItsOpenConnections(t *testing.T) {
	h := newHarness(t, allow{ok: true})
	c, err := h.dialAndHandshake(t, 1, h.hostPort(), 8080)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	echoRoundTrip(t, c, "before")
	h.relay.RemoveLine(1)
	if !isClosed(c) {
		t.Fatal("an open connection survived the removal of its line")
	}
}

func TestOneGatewayCannotTakeEveryPlaceOfALease(t *testing.T) {
	h := newHarness(t, allow{ok: true})
	var open []net.Conn
	defer func() {
		for _, c := range open {
			c.Close()
		}
	}()
	for i := 0; i < 16; i++ {
		c, err := h.dialAndHandshake(t, 1, h.hostPort(), 8080)
		if err != nil {
			t.Fatal(err)
		}
		open = append(open, c)
		echoRoundTrip(t, c, "x")
	}
	extra, err := h.dialAndHandshake(t, 1, h.hostPort(), 8080)
	if err != nil {
		t.Fatal(err)
	}
	defer extra.Close()
	extra.Write([]byte("x"))
	if !isClosed(extra) {
		t.Fatal("a seventeenth connection from one gateway was admitted")
	}
}

// ---- the Agent's side of the local socket ----

// fakeAgent is the Agent's end of the link: it sends the table, and answers checks.
func fakeAgent(t *testing.T) (net.Conn, net.Conn) {
	t.Helper()
	a, b := net.Pipe()
	t.Cleanup(func() { a.Close(); b.Close() })
	return a, b
}

func TestTheAgentLinkSetsTheLineAndAnswersTheCheck(t *testing.T) {
	cont := startEcho(t)
	relaySide, agentSide := fakeAgent(t)
	r := Attach(relaySide, DefaultLimits())
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	go r.Serve(context.Background(), ln)
	defer ln.Close()

	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	var gw, prov, gen, dig [32]byte
	rand.Read(gw[:])
	rand.Read(prov[:])
	rand.Read(gen[:])
	rand.Read(dig[:])
	line := Line{Lease: 9, HostPort: fmt.Sprintf("127.0.0.1:%d", ln.Addr().(*net.TCPAddr).Port), Container: cont.ln.Addr().String(), ContainerID: "cX",
		ContainerPort: 8080, Genesis: gen, Provider: prov, Gateway: gw, GatewayKey: pub, Digest: dig, Expires: time.Now().Unix() + 3600}
	go func() {
		WriteSet(agentSide, line)
		for {
			id, lease, cid, addr, err := ReadCheck(agentSide)
			if err != nil {
				return
			}
			ok := lease == 9 && cid == "cX" && addr == line.Container
			WriteChecked(agentSide, id, ok)
		}
	}()
	// the set must arrive before the connection; retry briefly
	var c net.Conn
	var err error
	for i := 0; i < 50; i++ {
		c, err = dialWith(ln.Addr().String(), gw, dig, 9, gen, prov, fmt.Sprintf("127.0.0.1:%d", ln.Addr().(*net.TCPAddr).Port), 8080, priv)
		if err == nil {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	echoRoundTrip(t, c, "through the agent")
	// losing the Agent closes everything
	agentSide.Close()
	if !isClosed(c) {
		t.Fatal("the connection survived the loss of the Agent")
	}
}

func dialWith(addr string, gw, dig [32]byte, lease uint64, gen, prov [32]byte, hp string, cp uint16, priv ed25519.PrivateKey) (net.Conn, error) {
	c, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		return nil, err
	}
	b := []byte{OpeningKind}
	var u8 [8]byte
	for i := 0; i < 8; i++ {
		u8[i] = byte(lease >> (8 * i))
	}
	b = append(b, u8[:]...)
	b = append(b, gw[:]...)
	b = append(b, dig[:]...)
	if _, err := c.Write(b); err != nil {
		c.Close()
		return nil, err
	}
	nonce := make([]byte, NonceSize)
	if _, err := io.ReadFull(c, nonce); err != nil {
		c.Close()
		return nil, err
	}
	var n32 [32]byte
	copy(n32[:], nonce)
	msg, _ := Message(gen, gw, prov, lease, hp, cp, dig, n32)
	if _, err := c.Write(ed25519.Sign(priv, msg)); err != nil {
		c.Close()
		return nil, err
	}
	return c, nil
}

// TestAfterTheAgentIsLostNoLineIsTaken: LH25. A lost link ends the relay's acceptance: no line
// is set, and openings close.
func TestAfterTheAgentIsLostNoLineIsTaken(t *testing.T) {
	h := newHarness(t, allow{ok: true})
	h.relay.MarkLost()
	if err := h.relay.SetLine(h.line(2)); err != ErrRefused {
		t.Fatalf("a line after the Agent was lost = %v, want ErrRefused", err)
	}
}

// TestAnExpiredLineIsRefused: LH25. A declaration at or past its not_after is not taken.
func TestAnExpiredLineIsRefused(t *testing.T) {
	h := newHarness(t, allow{ok: true})
	l := h.line(3)
	l.Expires = time.Now().Unix() - 1
	if err := h.relay.SetLine(l); err != ErrRefused {
		t.Fatalf("an expired line = %v, want ErrRefused", err)
	}
}

// TestTwoGatewaysOfOneLeaseHaveTheirOwnLines: LH31. A second gateway's line does not replace the first.
func TestTwoGatewaysOfOneLeaseHaveTheirOwnLines(t *testing.T) {
	h := newHarness(t, allow{ok: true})
	second := h.line(1)
	second.Gateway[0] ^= 0xff
	if err := h.relay.SetLine(second); err != nil {
		t.Fatal(err)
	}
	h.relay.mu.Lock()
	n := len(h.relay.entries)
	h.relay.mu.Unlock()
	if n != 2 {
		t.Fatalf("lines = %d, want 2 (one per gateway)", n)
	}
}

// TestAReplacedLineIsNotAdmitted: LH32. An opening made against a line that has since changed
// is not admitted into the new line.
func TestAReplacedLineIsNotAdmitted(t *testing.T) {
	h := newHarness(t, allow{ok: true})
	h.relay.mu.Lock()
	old := h.relay.entries[lineKey{lease: 1, gateway: h.gateway}]
	h.relay.mu.Unlock()
	changed := h.line(1)
	changed.HostPort = "127.0.0.1:9"
	if err := h.relay.SetLine(changed); err != nil {
		t.Fatal(err)
	}
	cn := &conn{lease: 1, gateway: h.gateway, client: nil, key: lineKey{lease: 1, gateway: h.gateway}, entry: old}
	if h.relay.admit(cn) {
		t.Fatal("an opening made against the replaced line was admitted")
	}
}

// LH25 (rest): a line without an end is not taken; a changed expiry replaces the line; the line's
// connections close at its expiry.
func TestALineWithoutAnEndIsNotTaken(t *testing.T) {
	h := newHarness(t, allow{ok: true})
	l := h.line(4)
	l.Expires = 0
	if err := h.relay.SetLine(l); err != ErrMalformed {
		t.Fatalf("a line with no end = %v, want ErrMalformed", err)
	}
}

func TestAChangedExpiryReplacesTheLine(t *testing.T) {
	h := newHarness(t, allow{ok: true})
	l := h.line(5)
	if err := h.relay.SetLine(l); err != nil {
		t.Fatal(err)
	}
	later := l
	later.Expires = l.Expires + 60
	if err := h.relay.SetLine(later); err != nil {
		t.Fatal(err)
	}
	h.relay.mu.Lock()
	got := h.relay.entries[lineKey{lease: 5, gateway: l.Gateway}].line.Expires
	h.relay.mu.Unlock()
	if got != later.Expires {
		t.Fatalf("a changed expiry was ignored: line keeps %d, want %d", got, later.Expires)
	}
}

func TestALineIsDroppedAtItsExpiry(t *testing.T) {
	h := newHarness(t, allow{ok: true})
	l := h.line(6)
	l.Expires = time.Now().Unix() + 1
	if err := h.relay.SetLine(l); err != nil {
		t.Fatal(err)
	}
	time.Sleep(1500 * time.Millisecond)
	h.relay.mu.Lock()
	_, still := h.relay.entries[lineKey{lease: 6, gateway: l.Gateway}]
	h.relay.mu.Unlock()
	if still {
		t.Fatal("the line outlived its expiry")
	}
}

// LH34: when the Agent's link ends, Lost is closed, so the command can exit.
func TestTheLostSignalFiresWhenTheAgentIsLost(t *testing.T) {
	h := newHarness(t, allow{ok: true})
	select {
	case <-h.relay.Lost():
		t.Fatal("lost before the Agent's link ended")
	default:
	}
	h.relay.MarkLost()
	h.relay.MarkLost()
	select {
	case <-h.relay.Lost():
	case <-time.After(time.Second):
		t.Fatal("Lost did not fire")
	}
}

// Two leases on two ports of one relay: a connection reaches only the lease published on its port,
// including a frame that names the other lease, and a port that no line publishes is closed at once.
func TestAConnectionReachesOnlyTheLeaseOfItsPort(t *testing.T) {
	h := newHarness(t, allow{ok: true})
	ln2, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln2.Close() })
	go h.relay.Serve(context.Background(), ln2)
	two := h.line(2)
	two.HostPort = fmt.Sprintf("127.0.0.1:%d", ln2.Addr().(*net.TCPAddr).Port)
	if err := h.relay.SetLine(two); err != nil {
		t.Fatal(err)
	}
	ln3, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln3.Close() })
	go h.relay.Serve(context.Background(), ln3)

	// closedAt reports whether the relay closed the connection before any byte came back.
	closedAt := func(addr string, lease uint64) bool {
		c, err := net.Dial("tcp", addr)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		c.Write(h.opening(lease, h.gateway, h.digest))
		c.SetReadDeadline(time.Now().Add(2 * time.Second))
		_, err = c.Read(make([]byte, 1))
		return err != nil && !isTimeout(err)
	}
	if !closedAt(h.addr, 2) {
		t.Fatal("a frame naming lease 2 on lease 1's port was not closed")
	}
	if closedAt(ln2.Addr().String(), 2) {
		t.Fatal("lease 2 on its own port was closed")
	}
	if !closedAt(ln3.Addr().String(), 1) {
		t.Fatal("a port that no line publishes was not closed at once")
	}
}

// A container that accepts and never answers: the silent case of a published port whose workload
// is alive but quiet. Its connections must not stop the same relay from serving another port.
func startSilent(t *testing.T) net.Listener {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			t.Cleanup(func() { c.Close() })
		}
	}()
	return ln
}

// A silent lease on one port does not block a visitor of another lease on the same relay.
func TestASilentLeaseDoesNotBlockAnotherLeaseOnTheRelay(t *testing.T) {
	h := newHarness(t, allow{ok: true})
	sil := startSilent(t)
	ln2, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln2.Close() })
	go h.relay.Serve(context.Background(), ln2)
	two := h.line(2)
	two.HostPort = fmt.Sprintf("127.0.0.1:%d", ln2.Addr().(*net.TCPAddr).Port)
	two.Container = sil.Addr().String()
	if err := h.relay.SetLine(two); err != nil {
		t.Fatal(err)
	}
	quiet, err := h.dialAndHandshakeAt(t, ln2.Addr().String(), 2, two.HostPort, 8080)
	if err != nil {
		t.Fatalf("lease 2 (silent) did not open: %v", err)
	}
	defer quiet.Close()
	visitor, err := h.dialAndHandshake(t, 1, h.hostPort(), 8080)
	if err != nil {
		t.Fatalf("lease 1 did not open while lease 2 is silent: %v", err)
	}
	defer visitor.Close()
	visitor.SetDeadline(time.Now().Add(3 * time.Second))
	echoRoundTrip(t, visitor, "still here")
}

// A stopped workload: the published port answers, but the container behind it is gone. The visitor
// is closed at once and does not wait for an idle timeout.
func TestAStoppedWorkloadClosesItsVisitorAtOnce(t *testing.T) {
	h := newHarness(t, allow{ok: true})
	gone, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	deadAddr := gone.Addr().String()
	gone.Close()
	ln2, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln2.Close() })
	go h.relay.Serve(context.Background(), ln2)
	two := h.line(2)
	two.HostPort = fmt.Sprintf("127.0.0.1:%d", ln2.Addr().(*net.TCPAddr).Port)
	two.Container = deadAddr
	if err := h.relay.SetLine(two); err != nil {
		t.Fatal(err)
	}
	c, err := h.dialAndHandshakeAt(t, ln2.Addr().String(), 2, two.HostPort, 8080)
	if err != nil {
		t.Fatalf("lease 2 did not open: %v", err)
	}
	defer c.Close()
	c.SetReadDeadline(time.Now().Add(2 * time.Second))
	start := time.Now()
	_, err = c.Read(make([]byte, 1))
	if err == nil || isTimeout(err) {
		t.Fatalf("the visitor of a stopped workload was not closed (read: %v after %v)", err, time.Since(start))
	}
}
