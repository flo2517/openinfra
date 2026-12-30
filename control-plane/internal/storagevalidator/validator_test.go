package storagevalidator

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"

	"github.com/openinfra/network/internal/pki"
	"github.com/openinfra/network/pkg/storagechallenge"
	storagev1 "github.com/openinfra/network/protocol/generated/go/storage/v1"
)

type clock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *clock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *clock) advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

// node is a storage node as the Agent will behave: it holds the bytes, checks
// who it talks to and answers what is asked.
type node struct {
	public  ed25519.PublicKey
	private ed25519.PrivateKey
	tree    storagechallenge.Tree
	data    map[Hash][]byte
}

func newNode(t *testing.T) *node {
	t.Helper()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	n := &node{public: public, private: private, data: map[Hash][]byte{}}
	var blobs []storagechallenge.Blob
	for i, size := range []int{3*storagechallenge.LeafSize + 5, 700, 40 * storagechallenge.LeafSize} {
		data := make([]byte, size)
		if _, err := rand.Read(data); err != nil {
			t.Fatal(err)
		}
		id := Hash{byte(i + 1)}
		n.data[id] = data
		blob, err := storagechallenge.NewBlob(id, data)
		if err != nil {
			t.Fatal(err)
		}
		blobs = append(blobs, blob)
	}
	if n.tree, err = storagechallenge.NewTree(blobs); err != nil {
		t.Fatal(err)
	}
	return n
}

type fixture struct {
	validator *Validator
	public    ed25519.PublicKey
	clock     *clock
	address   string
	node      *node
}

func newFixture(t *testing.T) *fixture { return newBoundedFixture(t, maxPending, maxPendingPerSource) }

func newBoundedFixture(t *testing.T, max, perSource int) *fixture {
	t.Helper()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	f := &fixture{public: public, clock: &clock{now: time.Now()}, node: newNode(t)}
	f.validator, err = New(Config{Genesis: Hash{1}, Account: Hash(public), Key: private, Now: f.clock.Now})
	if err != nil {
		t.Fatal(err)
	}
	f.validator.maxPending, f.validator.maxPendingPerSource = max, perSource
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	f.address = listener.Addr().String()
	ctx, cancel := context.WithCancel(context.Background())
	served := make(chan error, 1)
	go func() { served <- f.validator.Serve(ctx, listener) }()
	t.Cleanup(func() {
		cancel()
		if err := <-served; err != nil {
			t.Error(err)
		}
	})
	return f
}

func (f *fixture) expect(t *testing.T, round uint64) {
	t.Helper()
	err := f.validator.Expect(Assignment{
		Round: round, Seed: Hash{2}, Node: Hash(f.node.public), NodeKey: f.node.public,
		Commitments: []Commitment{{Tenant: Hash{9}, Commitment: f.node.tree.Commitment()}},
		Opened:      f.clock.Now(),
	})
	if err != nil {
		t.Fatal(err)
	}
}

func (f *fixture) settled(t *testing.T) []Outcome {
	t.Helper()
	out, err := f.validator.Settle()
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func certificate(t *testing.T, n *node) tls.Certificate {
	t.Helper()
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "node"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, n.public, n.private)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: n.private}
}

// behaviour is how the node of a test departs from an honest one.
type behaviour struct {
	round uint64
	// spoil changes the leaf of this sample; 0 spoils none.
	spoil int
	// leave closes the connection after the challenge.
	leave bool
	// before runs before the signature is sent.
	before         func()
	wrongSignature bool
}

func (f *fixture) attend(t *testing.T, n *node, how behaviour) error {
	t.Helper()
	var validatorKey Hash
	config := &tls.Config{
		MinVersion: tls.VersionTLS13, CurvePreferences: pki.CurvePreferences(),
		Certificates:       []tls.Certificate{certificate(t, n)},
		InsecureSkipVerify: true,
		VerifyConnection: func(state tls.ConnectionState) error {
			validatorKey = Hash(state.PeerCertificates[0].PublicKey.(ed25519.PublicKey))
			return nil
		},
	}
	conn, err := grpc.NewClient(f.address, grpc.WithTransportCredentials(credentials.NewTLS(config)))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	stream, err := storagev1.NewStorageChallengeServiceClient(conn).Attend(ctx)
	if err != nil {
		return err
	}
	if err := stream.Send(&storagev1.AttendRequest{Part: &storagev1.AttendRequest_Hello{
		Hello: &storagev1.AttendHello{Round: how.round}}}); err != nil {
		return err
	}
	response, err := stream.Recv()
	if err != nil {
		return err
	}
	challenge := response.Challenge
	expires := challenge.Tls.ExpiresUnix
	if !ed25519.Verify(f.public, storagechallenge.TLSStatement(Hash{1}, Hash(f.public), validatorKey, expires),
		challenge.Tls.Signature) {
		return errors.New("the TLS key is not the validator's")
	}
	c := storagechallenge.Challenge{Genesis: Hash{1}, Seed: Hash{2}, Node: Hash(f.node.public),
		Validator: Hash(f.public), Nonce: Hash(challenge.Nonce)}
	statement := storagechallenge.ChallengeStatement(c, how.round, challenge.TimeUnix)
	if !ed25519.Verify(f.public, statement, challenge.Signature) {
		return errors.New("the challenge is not signed")
	}
	if how.leave {
		return nil
	}
	commitment := n.tree.Commitment()
	samples, err := c.Samples([]storagechallenge.Commitment{commitment})
	if err != nil {
		t.Fatal(err)
	}
	leaves := sha256.New()
	for i, sample := range samples {
		blob, local, ok := n.tree.Locate(sample.Leaf)
		if !ok {
			t.Fatal("no such leaf")
		}
		data := n.data[blob.ID]
		leaf := append([]byte{}, data[local*storagechallenge.LeafSize:min(len(data), int(local+1)*storagechallenge.LeafSize)]...)
		answer, ok := n.tree.Prove(sample.Leaf, leaf)
		if !ok {
			t.Fatal("no proof")
		}
		if how.spoil == i+1 {
			leaf[0] ^= 1
		}
		message := &storagev1.ChallengeAnswer{Leaf: leaf, BlobLeaves: answer.BlobLeaves}
		for _, hash := range answer.BlobPath {
			message.BlobPath = append(message.BlobPath, hash[:])
		}
		for _, step := range answer.Path {
			message.Path = append(message.Path, &storagev1.CommitmentStep{Hash: step.Hash[:], Leaves: step.Leaves, Left: step.Left})
		}
		leaves.Write(leaf)
		if err := stream.Send(&storagev1.AttendRequest{Part: &storagev1.AttendRequest_Answer{Answer: message}}); err != nil {
			break
		}
	}
	if how.before != nil {
		how.before()
	}
	signature := ed25519.Sign(n.private,
		storagechallenge.AnswerStatement(statement, challenge.Signature, Hash(leaves.Sum(nil))))
	if how.wrongSignature {
		signature[0] ^= 1
	}
	_ = stream.Send(&storagev1.AttendRequest{Part: &storagev1.AttendRequest_Signature{
		Signature: &storagev1.AnswerSignature{Signature: signature}}})
	_ = stream.CloseSend()
	// The stream ends without a message: end of file is the success.
	if _, err := stream.Recv(); err != nil && err.Error() != "EOF" {
		return err
	}
	return nil
}

func one(t *testing.T, outcomes []Outcome, score uint16, reason string) {
	t.Helper()
	if len(outcomes) != 1 || outcomes[0].ScoreBps != score || outcomes[0].Reason != reason ||
		outcomes[0].PayloadHash == (Hash{}) || outcomes[0].Samples != storagechallenge.MinSamples {
		t.Fatalf("outcomes: %+v", outcomes)
	}
}

func TestANodeThatHoldsItsDataPassesOnce(t *testing.T) {
	f := newFixture(t)
	f.expect(t, 4)
	if got := f.settled(t); len(got) != 0 {
		t.Fatalf("settled before anything: %+v", got)
	}
	if err := f.attend(t, f.node, behaviour{round: 4}); err != nil {
		t.Fatal(err)
	}
	one(t, f.settled(t), 10_000, "answered")
	// Neither a second answer nor the same round again opens it.
	f.expect(t, 4)
	if err := f.attend(t, f.node, behaviour{round: 4}); err == nil {
		t.Fatal("answered twice")
	}
	if got := f.settled(t); len(got) != 0 {
		t.Fatalf("settled twice: %+v", got)
	}
	f.expect(t, 5)
	if err := f.attend(t, f.node, behaviour{round: 5}); err != nil {
		t.Fatal(err)
	}
	one(t, f.settled(t), 10_000, "answered")
}

func TestAWrongLeafOrSignatureScoresNothing(t *testing.T) {
	for reason, how := range map[string]behaviour{
		"wrong answer":    {round: 4, spoil: storagechallenge.MinSamples / 2},
		"wrong signature": {round: 4, wrongSignature: true},
	} {
		f := newFixture(t)
		f.expect(t, 4)
		if err := f.attend(t, f.node, how); err == nil {
			t.Fatalf("%s: accepted", reason)
		}
		one(t, f.settled(t), 0, reason)
	}
}

func TestOnlyTheExpectedNodeAndRoundAreServed(t *testing.T) {
	f := newFixture(t)
	f.expect(t, 4)
	stranger := newNode(t)
	if err := f.attend(t, stranger, behaviour{round: 4}); err == nil {
		t.Fatal("a stranger got a challenge")
	}
	if err := f.attend(t, f.node, behaviour{round: 3}); err == nil {
		t.Fatal("another round got a challenge")
	}
	if got := f.settled(t); len(got) != 0 {
		t.Fatalf("settled: %+v", got)
	}
}

func TestABrokenConnectionCanBeTakenUpAgain(t *testing.T) {
	f := newFixture(t)
	f.expect(t, 4)
	if err := f.attend(t, f.node, behaviour{round: 4, leave: true}); err != nil {
		t.Fatal(err)
	}
	// The validator takes a moment to see the connection is gone.
	var err error
	for range 100 {
		if err = f.attend(t, f.node, behaviour{round: 4}); err == nil {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if err != nil {
		t.Fatal(err)
	}
	one(t, f.settled(t), 10_000, "answered")
}

func TestSilenceAndLatenessScoreNothing(t *testing.T) {
	f := newFixture(t)
	f.expect(t, 4)
	f.clock.advance(connectWithin + time.Second)
	if err := f.attend(t, f.node, behaviour{round: 4}); err == nil {
		t.Fatal("connected too late")
	}
	one(t, f.settled(t), 0, "did not connect")

	f.expect(t, 5)
	late := func() { f.clock.advance(storagechallenge.Deadline(storagechallenge.MinSamples) + time.Second) }
	if err := f.attend(t, f.node, behaviour{round: 5, before: late}); err == nil {
		t.Fatal("answered too late")
	}
	one(t, f.settled(t), 0, "no answer in time")

	f.expect(t, 6)
	if err := f.attend(t, f.node, behaviour{round: 6, leave: true}); err != nil {
		t.Fatal(err)
	}
	f.clock.advance(storagechallenge.Deadline(storagechallenge.MinSamples) + time.Second)
	one(t, f.settled(t), 0, "no answer in time")

	// A round left unsettled when the next begins is not lost.
	f.expect(t, 7)
	f.expect(t, 8)
	one(t, f.settled(t), 0, "did not connect")
}

func TestANodeWithNothingToProveIsRefused(t *testing.T) {
	f := newFixture(t)
	if err := f.validator.Expect(Assignment{NodeKey: f.node.public}); err == nil {
		t.Fatal("no commitment")
	}
}

// silent opens a connection from source that never says anything.
func (f *fixture) silent(t *testing.T, source string) net.Conn {
	t.Helper()
	dialer := net.Dialer{LocalAddr: &net.TCPAddr{IP: net.ParseIP(source)}}
	conn, err := dialer.Dial("tcp", f.address)
	if err != nil {
		t.Skipf("no address %s here: %v", source, err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return conn
}

// closed says whether the other side closed conn within wait.
func closed(conn net.Conn, wait time.Duration) bool {
	_ = conn.SetReadDeadline(time.Now().Add(wait))
	buffer := make([]byte, 64)
	for {
		if _, err := conn.Read(buffer); err != nil {
			var timeout net.Error
			return !errors.As(err, &timeout) || !timeout.Timeout()
		}
	}
}

func TestOneSourceCannotTakeThePlacesOfOthers(t *testing.T) {
	f := newBoundedFixture(t, 100, 2)
	f.expect(t, 4)
	first, second := f.silent(t, "127.0.0.2"), f.silent(t, "127.0.0.2")
	// A third one of the same source takes the place of its oldest.
	third := f.silent(t, "127.0.0.2")
	if !closed(first, time.Second) {
		t.Fatal("a source was given a third place")
	}
	if err := f.attend(t, f.node, behaviour{round: 4}); err != nil {
		t.Fatal(err)
	}
	one(t, f.settled(t), 10_000, "answered")
	// The silent ones are dropped when their time to prove themselves is up.
	for _, conn := range []net.Conn{second, third} {
		if !closed(conn, handshakeTimeout+2*time.Second) {
			t.Fatal("a silent connection was kept")
		}
	}
}

func TestAFullListenerIsNotTheNodesFailure(t *testing.T) {
	f := newBoundedFixture(t, 2, 2)
	f.expect(t, 4)
	f.silent(t, "127.0.0.2")
	f.silent(t, "127.0.0.2")
	if other := f.silent(t, "127.0.0.3"); !closed(other, time.Second) {
		t.Fatal("a connection past the bound was left to wait")
	}
	f.clock.advance(connectWithin + time.Second)
	// Refusals that go on past the node's time do not lose the abstention.
	if other := f.silent(t, "127.0.0.3"); !closed(other, time.Second) {
		t.Fatal("a connection past the bound was left to wait")
	}
	out := f.settled(t)
	if len(out) != 1 || !out[0].Abstain || out[0].Reason != "the listener was full" {
		t.Fatalf("outcomes: %+v", out)
	}
	// The next round, with room, is judged again.
	f.clock.advance(time.Minute)
	f.expect(t, 5)
	f.clock.advance(connectWithin + time.Second)
	out = f.settled(t)
	if len(out) != 1 || out[0].Abstain {
		t.Fatalf("outcomes: %+v", out)
	}
}

func TestANodeHasOneConnectionAndTheNewestReplacesTheOlder(t *testing.T) {
	f := newFixture(t)
	f.expect(t, 4)
	open := func() (net.Conn, error) {
		raw, err := net.Dial("tcp", f.address)
		if err != nil {
			return nil, err
		}
		conn := tls.Client(raw, &tls.Config{
			MinVersion: tls.VersionTLS13, CurvePreferences: pki.CurvePreferences(), NextProtos: []string{"h2"},
			Certificates: []tls.Certificate{certificate(t, f.node)}, InsecureSkipVerify: true,
		})
		if err := conn.Handshake(); err != nil {
			return nil, err
		}
		// The HTTP/2 preface and empty settings, so that the server keeps it.
		_, err = conn.Write(append([]byte("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"), 0, 0, 0, 4, 0, 0, 0, 0, 0))
		return conn, err
	}
	older, err := open()
	if err != nil {
		t.Fatal(err)
	}
	defer older.Close()
	if closed(older, 200*time.Millisecond) {
		t.Fatal("the first connection was not kept")
	}
	newer, err := open()
	if err != nil {
		t.Fatal(err)
	}
	defer newer.Close()
	if !closed(older, 2*time.Second) {
		t.Fatal("two connections of one node")
	}
	if closed(newer, 200*time.Millisecond) {
		t.Fatal("the newest connection was refused")
	}
	// The node takes its challenge up again over a third.
	if err := f.attend(t, f.node, behaviour{round: 4}); err != nil {
		t.Fatal(err)
	}
	one(t, f.settled(t), 10_000, "answered")
}

func TestAWiderPrefixIsBoundedToo(t *testing.T) {
	g := &gate{perSource: 4, sources: map[netip.Prefix]int{}}
	take := func(ip string) bool {
		sources := sourcesOf(&net.TCPAddr{IP: net.ParseIP(ip), Port: 1})
		if !g.roomFor(sources) {
			return false
		}
		for _, source := range sources {
			g.sources[source]++
		}
		return true
	}
	// Four of each /64, until the /56 holds sixteen.
	for i := range 16 {
		if !take(fmt.Sprintf("2001:db8:0:%x::1", i/4)) {
			t.Fatalf("connection %d was refused", i)
		}
	}
	if take("2001:db8:0:ff::1") {
		t.Fatal("a /56 past its bound was let in")
	}
	// Three other /56 of the same /48 fill it at sixty-four.
	for i := range 48 {
		if !take(fmt.Sprintf("2001:db8:0:%x%02x::1", 1+i/16, i/4)) {
			t.Fatalf("connection %d was refused", i)
		}
	}
	if take("2001:db8:0:400::1") {
		t.Fatal("a /48 past its bound was let in")
	}
	if !take("2001:db8:1::1") || !take("192.0.2.1") {
		t.Fatal("another /48 or an IPv4 address was refused")
	}
}
