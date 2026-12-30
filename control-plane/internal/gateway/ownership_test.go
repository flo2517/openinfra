package gateway

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/openinfra/network/internal/challengeframe"
	"net"
	"os"
	"testing"
	"time"

	"github.com/openinfra/network/internal/compositesig"
)

func testKey(t *testing.T) *compositesig.PrivateKey {
	t.Helper()
	seed := bytes.Repeat([]byte{7}, compositesig.SeedSize)
	k, err := compositesig.NewPrivateKey(compositesig.Composite65, seed)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func testChallenge(t *testing.T, address string, lease uint64) Challenge {
	t.Helper()
	var genesis, account, bh [32]byte
	genesis[0], account[0], bh[0] = 1, 2, 3
	c, err := NewChallenge(genesis, account, lease, 500, bh, address)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestMessageGoldenVector(t *testing.T) {
	c := Challenge{Lease: 1, FinalizedBlock: 2, Address: "8.8.8.8:443"}
	// nonce 32 zeros, genesis 32 zeros, account 32 zeros, lease BE, block BE,
	// block hash 32 zeros, address length BE, address.
	want := make([]byte, 0, 32*3+8+8+32+2+13)
	want = append(want, make([]byte, 96)...)
	var u [8]byte
	binary.BigEndian.PutUint64(u[:], 1)
	want = append(want, u[:]...)
	binary.BigEndian.PutUint64(u[:], 2)
	want = append(want, u[:]...)
	want = append(want, make([]byte, 32)...)
	want = append(want, 0x00, 0x0b)
	want = append(want, []byte("8.8.8.8:443")...)
	if !bytes.Equal(c.Message(), want) {
		t.Fatalf("message encoding drifted:\n got %s\nwant %s", hex.EncodeToString(c.Message()), hex.EncodeToString(want))
	}
}

func TestHonestAnswerProvesTheEndpoint(t *testing.T) {
	k := testKey(t)
	c := testChallenge(t, "8.8.8.8:443", 9)
	sig, err := Answer(k, map[uint64]string{9: "8.8.8.8:443"}, c.Genesis, c.Account, c)
	if err != nil {
		t.Fatal(err)
	}
	if err := Verify(k.PublicKey(), c, sig); err != nil {
		t.Fatalf("an honest answer must verify: %v", err)
	}
}

func TestTheResponderSignsOnlyItsOwnAddressAndLeases(t *testing.T) {
	k := testKey(t)
	c := testChallenge(t, "8.8.8.8:443", 9)
	if _, err := Answer(k, map[uint64]string{9: "1.1.1.1:443"}, c.Genesis, c.Account, c); !errors.Is(err, ErrProofRefused) {
		t.Fatalf("a foreign address must be refused, got %v", err)
	}
	if _, err := Answer(k, map[uint64]string{10: "8.8.8.8:443"}, c.Genesis, c.Account, c); !errors.Is(err, ErrProofRefused) {
		t.Fatalf("a foreign lease must be refused, got %v", err)
	}
}

func TestAnAnswerDoesNotProveAnyOtherChallenge(t *testing.T) {
	k := testKey(t)
	c := testChallenge(t, "8.8.8.8:443", 9)
	sig, _ := Answer(k, map[uint64]string{9: "8.8.8.8:443"}, c.Genesis, c.Account, c)

	mutations := map[string]func(Challenge) Challenge{
		"fresh nonce (replay)": func(x Challenge) Challenge { x.Nonce[0] ^= 1; return x },
		"other genesis":        func(x Challenge) Challenge { x.Genesis[0] ^= 1; return x },
		"other account":        func(x Challenge) Challenge { x.Account[0] ^= 1; return x },
		"other lease":          func(x Challenge) Challenge { x.Lease++; return x },
		"other block":          func(x Challenge) Challenge { x.FinalizedBlock++; return x },
		"other block hash":     func(x Challenge) Challenge { x.FinalizedBlockHash[0] ^= 1; return x },
		"other address":        func(x Challenge) Challenge { x.Address = "8.8.4.4:443"; return x },
	}
	for name, mut := range mutations {
		if err := Verify(k.PublicKey(), mut(c), sig); !errors.Is(err, ErrProofRefused) {
			t.Errorf("%s: a proof must not transfer, got %v", name, err)
		}
	}
}

func TestAnotherKeyCannotProve(t *testing.T) {
	k := testKey(t)
	other, _ := compositesig.NewPrivateKey(compositesig.Composite65, bytes.Repeat([]byte{9}, compositesig.SeedSize))
	c := testChallenge(t, "8.8.8.8:443", 9)
	sig, _ := Answer(other, map[uint64]string{9: "8.8.8.8:443"}, c.Genesis, c.Account, c)
	if err := Verify(k.PublicKey(), c, sig); !errors.Is(err, ErrProofRefused) {
		t.Fatalf("a signature by another key must be refused, got %v", err)
	}
}

// The probe runs over one connection: the challenge goes out and the answer
// comes back on the same connection. A responder on a different connection is
// not an answer.
// tcpPair returns a client connection and the server side, over loopback, so the
// connection's remote address is a real ip:port.
func tcpPair(t *testing.T) (client net.Conn, server net.Conn, addr string) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	accepted := make(chan net.Conn, 1)
	go func() {
		c, err := ln.Accept()
		if err == nil {
			accepted <- c
		}
	}()
	client, err = net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { client.Close() })
	return client, <-accepted, ln.Addr().String()
}

func TestProbeReadsTheAnswerOnTheSameConnection(t *testing.T) {
	k := testKey(t)
	client, server, addr := tcpPair(t)
	c := testChallenge(t, addr, 9)
	go func() {
		defer server.Close()
		var kind [1]byte
		_, _ = readFull(server, kind[:])
		f, _ := challengeframe.ReadAfterKind(server)
		sig, _ := k.Sign(ProofContext, f.Message)
		out := make([]byte, 2, 2+len(sig))
		binary.BigEndian.PutUint16(out, uint16(len(sig)))
		_, _ = server.Write(append(out, sig...))
	}()
	if err := Probe(context.Background(), client, k.PublicKey(), c, testTransport(t), 2*time.Second); err != nil {
		t.Fatalf("an honest responder on the connection must pass: %v", err)
	}
}

func TestProbeRefusesASilentResponder(t *testing.T) {
	k := testKey(t)
	client, server, addr := tcpPair(t)
	c := testChallenge(t, addr, 9)
	go func() {
		defer server.Close()
		var kind [1]byte
		_, _ = readFull(server, kind[:])
		_, _ = challengeframe.ReadAfterKind(server)
		time.Sleep(500 * time.Millisecond) // read the challenge, then say nothing
	}()
	if err := Probe(context.Background(), client, k.PublicKey(), c, testTransport(t), 200*time.Millisecond); !errors.Is(err, ErrProofRefused) {
		t.Fatalf("no answer must be refused, got %v", err)
	}
}

// GP1, relay case: a challenge naming host A must not be sent over a connection
// to host B. The probe refuses before any answer is read.
func TestProbeRefusesAChallengeRelayedToAnotherHost(t *testing.T) {
	k := testKey(t)
	client, _, _ := tcpPair(t)
	c := testChallenge(t, "127.0.0.1:1", 9) // names some other host
	if err := Probe(context.Background(), client, k.PublicKey(), c, testTransport(t), time.Second); !errors.Is(err, ErrProofRefused) {
		t.Fatalf("a challenge for another host must be refused on this connection, got %v", err)
	}
}

// GP1, relay case at the prober: a challenge for A is never dialled to B.
func TestProberRefusesAChallengeForAnotherEndpointWithoutDialing(t *testing.T) {
	dialed := make(chan struct{}, 1)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		if c, err := ln.Accept(); err == nil {
			dialed <- struct{}{}
			c.Close()
		}
	}()
	p := NewProber(time.Now, true, OwnSet{})
	p.SetTransport(testTransport(t))
	c := testChallenge(t, "127.0.0.1:1", 9)
	err = p.Probe(context.Background(), ln.Addr().String(), testKey(t).PublicKey(), c)
	if !errors.Is(err, ErrProofRefused) {
		t.Fatalf("a mismatched endpoint must be refused, got %v", err)
	}
	select {
	case <-dialed:
		t.Fatal("the probe dialled the endpoint despite the mismatch")
	case <-time.After(100 * time.Millisecond):
	}
}

// GP2: a responder refuses a genesis or account that is not its own.
func TestResponderRefusesAForeignGenesisOrAccount(t *testing.T) {
	k := testKey(t)
	c := testChallenge(t, "8.8.8.8:443", 9)
	leases := map[uint64]bool{9: true}
	if _, err := Answer(k, pubOf(leases, c.Address), [32]byte{0xEE}, c.Account, c); !errors.Is(err, ErrProofRefused) {
		t.Fatalf("a foreign genesis must be refused, got %v", err)
	}
	if _, err := Answer(k, pubOf(leases, c.Address), c.Genesis, [32]byte{0xEE}, c); !errors.Is(err, ErrProofRefused) {
		t.Fatalf("a foreign account must be refused, got %v", err)
	}
	if _, err := Answer(k, pubOf(leases, c.Address), c.Genesis, c.Account, c); err != nil {
		t.Fatalf("its own genesis and account must be answered: %v", err)
	}
}

// GP3: a total cap per window holds even when every source is distinct.
func TestChallengeLimiterTotalCapHoldsAcrossSources(t *testing.T) {
	clk := time.Unix(1_700_000_000, 0)
	l := NewChallengeLimiter(func() time.Time { return clk }, 5, 100, time.Minute)
	allowed := 0
	for i := 0; i < 20000; i++ {
		if l.Allow(fmt.Sprintf("198.51.%d.%d:1", i/256, i%256)) {
			allowed++
		}
	}
	if allowed != 100 {
		t.Fatalf("20000 distinct sources must get exactly the total of 100, got %d", allowed)
	}
}

// GP3: IPv6 sources are keyed by /64, so one /64 cannot take the per-source
// allowance many times over.
func TestChallengeLimiterKeysIPv6By64(t *testing.T) {
	clk := time.Unix(1_700_000_000, 0)
	l := NewChallengeLimiter(func() time.Time { return clk }, 2, 1000, time.Minute)
	if !l.Allow("[2001:db8:1:1::1]:1") || !l.Allow("[2001:db8:1:1::2]:1") {
		t.Fatal("two challenges from one /64 are within its allowance")
	}
	if l.Allow("[2001:db8:1:1::3]:1") {
		t.Fatal("a third address in the same /64 must share the allowance")
	}
}

func readFull(c net.Conn, b []byte) (int, error) {
	n := 0
	for n < len(b) {
		m, err := c.Read(b[n:])
		n += m
		if err != nil {
			return n, err
		}
	}
	return n, nil
}

// vectorChallenge is the fixed challenge both sides use for the cross-language
// check: every field is set, so a byte-order or length mistake shows up.
func vectorChallenge() Challenge {
	var c Challenge
	for i := range c.Nonce {
		c.Nonce[i] = byte(0x10 + i)
		c.Genesis[i] = byte(0x20 + i)
		c.Account[i] = byte(0x30 + i)
		c.FinalizedBlockHash[i] = byte(0x40 + i)
	}
	c.Lease = 0x0102030405060708
	c.FinalizedBlock = 0x1112131415161718
	c.Address = "203.0.113.9:4443"
	return c
}

type proofVector struct {
	Seed           string `json:"seed_hex"`
	PublicKey      string `json:"public_key_hex"`
	Nonce          string `json:"nonce_hex"`
	Genesis        string `json:"genesis_hex"`
	Account        string `json:"account_hex"`
	Lease          uint64 `json:"lease"`
	FinalizedBlock uint64 `json:"finalized_block"`
	BlockHash      string `json:"finalized_block_hash_hex"`
	Address        string `json:"address"`
	Message        string `json:"message_hex"`
	Signature      string `json:"signature_hex"`
}

func toVector(t *testing.T, seed []byte, k *compositesig.PrivateKey, c Challenge, sig []byte) proofVector {
	t.Helper()
	return proofVector{
		Seed:           hex.EncodeToString(seed),
		PublicKey:      hex.EncodeToString(k.PublicKey()),
		Nonce:          hex.EncodeToString(c.Nonce[:]),
		Genesis:        hex.EncodeToString(c.Genesis[:]),
		Account:        hex.EncodeToString(c.Account[:]),
		Lease:          c.Lease,
		FinalizedBlock: c.FinalizedBlock,
		BlockHash:      hex.EncodeToString(c.FinalizedBlockHash[:]),
		Address:        c.Address,
		Message:        hex.EncodeToString(c.Message()),
		Signature:      hex.EncodeToString(sig),
	}
}

// TestWriteGoCrossVector regenerates testdata/endpoint-proof-go.json. It runs
// only when OPENINFRA_WRITE_PROOF_VECTOR is set, so the committed file is
// stable.
func TestWriteGoCrossVector(t *testing.T) {
	if os.Getenv("OPENINFRA_WRITE_PROOF_VECTOR") == "" {
		t.Skip("set OPENINFRA_WRITE_PROOF_VECTOR=1 to regenerate the vector")
	}
	seed := bytes.Repeat([]byte{7}, compositesig.SeedSize)
	k, err := compositesig.NewPrivateKey(compositesig.Composite65, seed)
	if err != nil {
		t.Fatal(err)
	}
	c := vectorChallenge()
	sig, err := Answer(k, map[uint64]string{c.Lease: c.Address}, c.Genesis, c.Account, c)
	if err != nil {
		t.Fatal(err)
	}
	out, _ := json.MarshalIndent(toVector(t, seed, k, c, sig), "", "  ")
	if err := os.WriteFile("testdata/endpoint-proof-go.json", append(out, '\n'), 0o644); err != nil {
		t.Fatal(err)
	}
}

// TestVerifiesTheRustVector checks a signature made by the Rust responder
// (agent-core/src/endpoint_proof.rs) against this Go verifier.
func TestVerifiesTheRustVector(t *testing.T) {
	raw, err := os.ReadFile("testdata/endpoint-proof-rust.json")
	if err != nil {
		t.Fatal(err)
	}
	var v proofVector
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	c := challengeFromVector(t, v)
	if hex.EncodeToString(c.Message()) != v.Message {
		t.Fatal("Go and Rust disagree on the message bytes")
	}
	pub, _ := hex.DecodeString(v.PublicKey)
	sig, _ := hex.DecodeString(v.Signature)
	if err := Verify(pub, c, sig); err != nil {
		t.Fatalf("the Rust signature must verify in Go: %v", err)
	}
}

func challengeFromVector(t *testing.T, v proofVector) Challenge {
	t.Helper()
	var c Challenge
	for name, pair := range map[string]struct {
		dst *[32]byte
		src string
	}{"nonce": {&c.Nonce, v.Nonce}, "genesis": {&c.Genesis, v.Genesis}, "account": {&c.Account, v.Account}, "block hash": {&c.FinalizedBlockHash, v.BlockHash}} {
		b, err := hex.DecodeString(pair.src)
		if err != nil || len(b) != 32 {
			t.Fatalf("%s: bad hex", name)
		}
		copy(pair.dst[:], b)
	}
	c.Lease, c.FinalizedBlock, c.Address = v.Lease, v.FinalizedBlock, v.Address
	return c
}

func TestProberRefusesABadPolicyTargetWithoutDialing(t *testing.T) {
	p := NewProber(time.Now, false, OwnSet{})
	p.SetTransport(testTransport(t))
	err := p.Probe(context.Background(), "169.254.169.254:80", nil, Challenge{Address: "169.254.169.254:80"})
	if !errors.Is(err, ErrEndpointRefused) {
		t.Fatalf("a metadata address must be refused before any dial, got %v", err)
	}
}

func TestProberBacksOffAfterAFailure(t *testing.T) {
	clk := time.Unix(1_700_000_000, 0)
	now := func() time.Time { return clk }
	silent, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer silent.Close()
	go func() {
		for {
			c, err := silent.Accept()
			if err != nil {
				return
			}
			c.Close() // no answer: every probe fails
		}
	}()
	p := NewProber(now, true, OwnSet{})
	p.SetTransport(testTransport(t))
	ep := silent.Addr().String()
	c := testChallenge(t, ep, 9)
	k := testKey(t)
	if err := p.Probe(context.Background(), ep, k.PublicKey(), c); err == nil {
		t.Fatal("a silent endpoint must fail the probe")
	}
	if err := p.Probe(context.Background(), ep, k.PublicKey(), c); !errors.Is(err, ErrBackingOff) {
		t.Fatalf("the next probe must back off, got %v", err)
	}
	clk = clk.Add(2 * time.Second)
	if err := p.Probe(context.Background(), ep, k.PublicKey(), c); errors.Is(err, ErrBackingOff) {
		t.Fatal("after the window the probe may run again")
	}
	if p.Failures(ep) != 2 {
		t.Fatalf("want 2 failures, got %d", p.Failures(ep))
	}
}

func TestChallengeLimiterBoundsOneSource(t *testing.T) {
	clk := time.Unix(1_700_000_000, 0)
	l := NewChallengeLimiter(func() time.Time { return clk }, 2, 1000, time.Minute)
	if !l.Allow("a") || !l.Allow("a") {
		t.Fatal("two challenges per window must be answered")
	}
	if l.Allow("a") {
		t.Fatal("the third challenge from one source must be refused")
	}
	if !l.Allow("b") {
		t.Fatal("another source is not affected")
	}
}

func TestGlobalUnicastOnlyForIPv6(t *testing.T) {
	for _, ep := range []string{"[fc00::1]:443", "[fe80::1]:443", "[ff02::1]:443", "[::1]:443", "[3fff::1]:443"} {
		if err := validateEndpoint(ep, false, OwnSet{}); !errors.Is(err, ErrEndpointRefused) {
			t.Errorf("%s must be refused, got %v", ep, err)
		}
	}
	if err := validateEndpoint("[2606:4700:4700::1111]:443", false, OwnSet{}); err != nil {
		t.Fatalf("a global unicast IPv6 literal must be accepted: %v", err)
	}
}

func TestWideIPv6PrefixCapCountsAcrossSixtyFourBitSubnets(t *testing.T) {
	g, err := New(Config{NoOwnAddresses: true, ListenAddr: "127.0.0.1:0", Group: []uint64{1},
		Endpoints: map[uint64]string{1: "127.0.0.1:9"}, AllowLoopbackEndpoints: true,
		Quorum: 1, Now: time.Now, MaxConnsPerWidePrefix: 2, MaxConnsPerSource: 100,
		MaxNewPerSecond: 100, MaxNewPerSecondPerSource: 100})
	if err != nil {
		t.Fatal(err)
	}
	a := sourceKey("[2001:db8:1:1::5]:1")
	b := sourceKey("[2001:db8:1:2::5]:1") // another /64, same /48
	if !g.admit(a) || !g.admit(b) {
		t.Fatal("two connections in one /48 must be admitted")
	}
	if g.admit(sourceKey("[2001:db8:1:3::9]:1")) {
		t.Fatal("a third connection from the same /48 must be refused")
	}
	if !g.admit(sourceKey("[2001:db8:2::5]:1")) {
		t.Fatal("another /48 must not be affected")
	}
}

// pubOf maps every lease of the set to one host:port, the test form of the
// per-lease published map (GR1).
func pubOf(leases map[uint64]bool, addr string) map[uint64]string {
	out := make(map[uint64]string, len(leases))
	for l := range leases {
		out[l] = addr
	}
	return out
}
