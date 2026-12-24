// Package storagevalidator is a validator's side of the blob challenge of
// ADR-080: it waits for the storage nodes of its committees, asks each for
// leaves of what it committed to, and checks the answers.
//
// It reads no chain. The caller tells it which nodes to expect and with what
// commitments, and takes the outcomes to submit as evidence. Nothing starts it
// yet: the chain calls that record commitments are not on main.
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
	"sync"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/keepalive"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"

	"github.com/openinfra/network/internal/pki"
	"github.com/openinfra/network/pkg/storagechallenge"
	storagev1 "github.com/openinfra/network/protocol/generated/go/storage/v1"
)

const (
	// connectWithin is how long after a round's first block is finalized a node
	// has to connect.
	connectWithin = 60 * time.Second
	// statementFor is how long a TLS statement lasts.
	statementFor = time.Hour
	// maxMessage holds a leaf and both paths.
	maxMessage = 16 << 10
	// forgetAfter is when a settled node that no later round named is dropped.
	forgetAfter = 30 * time.Minute
)

// Hash is 32 bytes: a hash or an account id.
type Hash = storagechallenge.Hash

// Commitment is one tenant's commitment in force on a node.
type Commitment struct {
	Tenant Hash
	storagechallenge.Commitment
}

// Assignment is one node this validator has to challenge in one round.
type Assignment struct {
	Round uint64
	Seed  Hash
	Node  Hash
	// NodeKey is the node's current key at the finalized head.
	NodeKey ed25519.PublicKey
	// Commitments are those in force for the window, ordered by tenant.
	Commitments []Commitment
	// Opened is when the round's first block was finalized.
	Opened time.Time
}

// Outcome is what to submit for one node and round.
type Outcome struct {
	Node  Hash
	Round uint64
	// Abstain says to submit nothing: the listener turned connections away for
	// lack of room while this node had still to connect.
	Abstain bool
	// ScoreBps is 10000 if every sample verified in time, else 0.
	ScoreBps    uint16
	Samples     uint32
	PayloadHash Hash
	Reason      string
}

// Config names the validator.
type Config struct {
	Genesis, Account Hash
	// Key is the account's current key: it signs challenges and TLS statements.
	// SetKey changes it after a rotation.
	Key ed25519.PrivateKey
	// Now is the clock; nil is time.Now.
	Now func() time.Time
	// OnFull is told each time the listener turned a connection away for lack
	// of room, which the operator should know. It must not block.
	OnFull func()
}

// Validator holds the challenges of the rounds in progress.
type Validator struct {
	cfg         Config
	certificate tls.Certificate
	tlsKey      Hash

	mu    sync.Mutex
	nodes map[Hash]*pending
	// done are the outcomes not yet taken.
	done []Outcome
	// maxPending and maxPendingPerSource are the listener's bounds.
	maxPending, maxPendingPerSource int
}

type pending struct {
	Assignment
	commitments []storagechallenge.Commitment
	// count is the number of samples, and samples are set with the challenge.
	count   int
	samples []storagechallenge.Sample
	// The challenge, once made: the same for every connection of the round.
	message   *storagev1.StorageChallenge
	statement []byte
	sentAt    time.Time
	settled   bool
	// keptOut marks a node that had still to connect when the listener turned a
	// connection away.
	keptOut bool
}

// New makes a validator with a fresh TLS key.
func New(cfg Config) (*Validator, error) {
	if len(cfg.Key) != ed25519.PrivateKeySize {
		return nil, errors.New("storagevalidator: an Ed25519 key is required")
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("storagevalidator: TLS key: %w", err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "openinfra-storage-validator"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(365 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, public, private)
	if err != nil {
		return nil, fmt.Errorf("storagevalidator: certificate: %w", err)
	}
	return &Validator{
		cfg:         cfg,
		certificate: tls.Certificate{Certificate: [][]byte{der}, PrivateKey: private},
		tlsKey:      Hash(public),
		nodes:       map[Hash]*pending{},

		maxPending: maxPending, maxPendingPerSource: maxPendingPerSource,
	}, nil
}

// Account is the account the validator challenges as.
func (v *Validator) Account() Hash { return v.cfg.Account }

// PublicKey is the public half of the key it signs with.
func (v *Validator) PublicKey() Hash {
	v.mu.Lock()
	defer v.mu.Unlock()
	return Hash(v.cfg.Key[ed25519.SeedSize:])
}

// SetKey takes the account's new current key.
func (v *Validator) SetKey(key ed25519.PrivateKey) error {
	if len(key) != ed25519.PrivateKeySize {
		return errors.New("storagevalidator: an Ed25519 key is required")
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	v.cfg.Key = key
	return nil
}

func (v *Validator) turnedAway() {
	if v.cfg.OnFull != nil {
		v.cfg.OnFull()
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	at := v.cfg.Now()
	for _, p := range v.nodes {
		p.note(at)
	}
}

// note marks the node if at falls while it had still to connect.
func (p *pending) note(at time.Time) {
	if !p.settled && p.message == nil && !at.Before(p.Opened) && !at.After(p.Opened.Add(connectWithin)) {
		p.keptOut = true
	}
}

// Expect adds a node to challenge. A later round replaces the one held for the
// node, which is settled as it stands; the same round again changes nothing.
func (v *Validator) Expect(a Assignment) error {
	if len(a.NodeKey) != ed25519.PublicKeySize {
		return errors.New("storagevalidator: the node has no key")
	}
	commitments := make([]storagechallenge.Commitment, len(a.Commitments))
	for i, c := range a.Commitments {
		commitments[i] = c.Commitment
	}
	// The count of samples does not depend on the nonce, and this refuses no
	// commitment, too many or an empty one before the node is expected.
	samples, err := storagechallenge.Challenge{}.Samples(commitments)
	if err != nil {
		return err
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	if held, ok := v.nodes[a.Node]; ok {
		if held.Round >= a.Round {
			return nil
		}
		if err := v.overdue(held, v.cfg.Now(), true); err != nil {
			return err
		}
	}
	v.nodes[a.Node] = &pending{Assignment: a, commitments: commitments, count: len(samples)}
	return nil
}

// Settle returns the outcomes reached since the last call: nodes that answered,
// and those that did not connect or answer in time.
func (v *Validator) Settle() ([]Outcome, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	now := v.cfg.Now()
	for node, p := range v.nodes {
		if err := v.overdue(p, now, false); err != nil {
			return nil, err
		}
		if p.settled && now.Sub(p.Opened) > forgetAfter {
			delete(v.nodes, node)
		}
	}
	out := v.done
	v.done = nil
	return out, nil
}

// overdue fails a node whose time is up, or, when the round is over, any node
// not yet settled. v.mu is held.
func (v *Validator) overdue(p *pending, now time.Time, over bool) error {
	switch {
	case p.settled:
	case p.message == nil && (over || now.Sub(p.Opened) > connectWithin):
		if err := v.challenge(p, now); err != nil {
			return err
		}
		if p.keptOut {
			v.settle(p, false, "the listener was full", nil, nil)
			v.done[len(v.done)-1].Abstain = true
			break
		}
		v.settle(p, false, "did not connect", nil, nil)
	case p.message != nil && (over || now.Sub(p.sentAt) > storagechallenge.Deadline(p.count)):
		v.settle(p, false, "no answer in time", nil, nil)
	}
	return nil
}

// challenge makes the node's challenge, with a nonce of this moment. v.mu is
// held.
func (v *Validator) challenge(p *pending, now time.Time) error {
	c := storagechallenge.Challenge{Genesis: v.cfg.Genesis, Seed: p.Seed, Node: p.Node, Validator: v.cfg.Account}
	if _, err := rand.Read(c.Nonce[:]); err != nil {
		return fmt.Errorf("storagevalidator: nonce: %w", err)
	}
	samples, err := c.Samples(p.commitments)
	if err != nil {
		return err
	}
	at := uint64(now.Unix())
	p.samples, p.sentAt = samples, now
	p.statement = storagechallenge.ChallengeStatement(c, p.Round, at)
	p.message = &storagev1.StorageChallenge{
		Round: p.Round, Nonce: c.Nonce[:], TimeUnix: at, Signature: ed25519.Sign(v.cfg.Key, p.statement),
	}
	for _, commitment := range p.Commitments {
		p.message.Commitments = append(p.message.Commitments, &storagev1.SampledCommitment{
			Tenant: commitment.Tenant[:], RootHash: commitment.Root[:], LeafCount: commitment.Leaves,
		})
	}
	return nil
}

// settle records the outcome, once. v.mu is held.
func (v *Validator) settle(p *pending, passed bool, reason string, answer, signature []byte) {
	if p.settled {
		return
	}
	p.settled = true
	outcome := Outcome{
		Node: p.Node, Round: p.Round, Reason: reason, Samples: uint32(p.count),
		PayloadHash: storagechallenge.PayloadHash(p.statement, p.message.Signature, answer, signature),
	}
	if passed {
		outcome.ScoreBps = 10_000
	}
	v.done = append(v.done, outcome)
}

// expected is the node whose key is key, if one is still to answer.
func (v *Validator) expected(key ed25519.PublicKey) *pending {
	v.mu.Lock()
	defer v.mu.Unlock()
	for _, p := range v.nodes {
		if !p.settled && p.NodeKey.Equal(key) {
			return p
		}
	}
	return nil
}

// Serve answers on listener until ctx ends. Only a key of an expected node gets
// past TLS.
func (v *Validator) Serve(ctx context.Context, listener net.Listener) error {
	config := &tls.Config{
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: pki.CurvePreferences(),
		Certificates:     []tls.Certificate{v.certificate},
		// A node's certificate is self-signed: there is no authority to chain
		// it to. Its key is checked against the registry's, and TLS proves the
		// node holds it. No session is resumed, so the check runs each time;
		// Attend checks the key again.
		ClientAuth:             tls.RequireAnyClientCert,
		VerifyConnection:       pki.RequireEd25519Leaf,
		SessionTicketsDisabled: true,
		VerifyPeerCertificate: func(raw [][]byte, _ [][]*x509.Certificate) error {
			if len(raw) == 0 {
				return errors.New("storagevalidator: no certificate")
			}
			certificate, err := x509.ParseCertificate(raw[0])
			if err != nil {
				return err
			}
			if key, ok := certificate.PublicKey.(ed25519.PublicKey); !ok || v.expected(key) == nil {
				return errors.New("storagevalidator: not a node expected here")
			}
			return nil
		},
	}
	server := grpc.NewServer(
		grpc.Creds(admitting{credentials.NewTLS(config)}),
		grpc.MaxRecvMsgSize(maxMessage),
		grpc.MaxHeaderListSize(maxMessage),
		grpc.MaxConcurrentStreams(1),
		grpc.ConnectionTimeout(handshakeTimeout),
		grpc.KeepaliveParams(keepalive.ServerParameters{MaxConnectionIdle: 30 * time.Second}),
	)
	storagev1.RegisterStorageChallengeServiceServer(server, &service{v: v})
	stop := context.AfterFunc(ctx, server.Stop)
	defer stop()
	err := server.Serve(newGate(listener, v.maxPending, v.maxPendingPerSource, v.turnedAway))
	if ctx.Err() != nil {
		return nil
	}
	return err
}

type service struct {
	storagev1.UnimplementedStorageChallengeServiceServer
	v *Validator
}

type stream = grpc.BidiStreamingServer[storagev1.AttendRequest, storagev1.AttendResponse]

func (s *service) Attend(conn stream) error {
	from, ok := peer.FromContext(conn.Context())
	if !ok {
		return status.Error(codes.Unauthenticated, "no peer")
	}
	info, ok := from.AuthInfo.(credentials.TLSInfo)
	if !ok || len(info.State.PeerCertificates) == 0 {
		return status.Error(codes.Unauthenticated, "no client certificate")
	}
	key, _ := info.State.PeerCertificates[0].PublicKey.(ed25519.PublicKey)
	p := s.v.expected(key)
	if p == nil {
		return status.Error(codes.PermissionDenied, "no challenge is waiting for this node")
	}
	// The handler returns when the time is up, which ends the stream and so the
	// goroutine below.
	done := make(chan error, 1)
	timer := time.NewTimer(connectWithin + storagechallenge.Deadline(p.count))
	defer timer.Stop()
	go func() { done <- s.v.attend(conn, p) }()
	select {
	case err := <-done:
		return err
	case <-timer.C:
		return status.Error(codes.DeadlineExceeded, "too slow")
	}
}

// attend is one connection of one challenge. A connection that breaks leaves the
// challenge open until its deadline; a wrong answer closes it.
func (v *Validator) attend(conn stream, p *pending) error {
	first, err := conn.Recv()
	if err != nil {
		return err
	}
	if hello := first.GetHello(); hello == nil || hello.Round != p.Round {
		return status.Error(codes.FailedPrecondition, "not the round expected")
	}
	message, err := v.begin(p)
	if err != nil {
		return err
	}
	if err := conn.Send(&storagev1.AttendResponse{Challenge: message}); err != nil {
		return err
	}
	leaves := sha256.New()
	for _, sample := range p.samples {
		request, err := conn.Recv()
		if err != nil {
			return err
		}
		answer, ok := readAnswer(request.GetAnswer())
		if !ok || !p.commitments[sample.Commitment].Verify(sample.Leaf, answer) {
			return v.refuse(p, "wrong answer")
		}
		leaves.Write(answer.Leaf)
	}
	last, err := conn.Recv()
	if err != nil {
		return err
	}
	statement := storagechallenge.AnswerStatement(p.statement, message.Signature, Hash(leaves.Sum(nil)))
	signature := last.GetSignature().GetSignature()
	if !ed25519.Verify(p.NodeKey, statement, signature) {
		return v.refuse(p, "wrong signature")
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.cfg.Now().Sub(p.sentAt) > storagechallenge.Deadline(p.count) {
		v.settle(p, false, "no answer in time", statement, signature)
		return status.Error(codes.DeadlineExceeded, "no answer in time")
	}
	v.settle(p, true, "answered", statement, signature)
	return nil
}

// begin takes the challenge for one connection and returns it with a fresh TLS
// statement.
func (v *Validator) begin(p *pending) (*storagev1.StorageChallenge, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	now := v.cfg.Now()
	switch {
	case p.settled:
		return nil, status.Error(codes.FailedPrecondition, "this round is settled")
	case p.message == nil && now.Sub(p.Opened) > connectWithin:
		return nil, status.Error(codes.DeadlineExceeded, "too late for this round")
	case p.message == nil:
		if err := v.challenge(p, now); err != nil {
			return nil, status.Error(codes.Internal, "no challenge could be made")
		}
	}
	expires := uint64(now.Add(statementFor).Unix())
	message := &storagev1.StorageChallenge{
		Round: p.message.Round, Nonce: p.message.Nonce, TimeUnix: p.message.TimeUnix,
		Commitments: p.message.Commitments, Signature: p.message.Signature,
		Tls: &storagev1.ValidatorTlsStatement{
			ExpiresUnix: expires,
			Signature: ed25519.Sign(v.cfg.Key,
				storagechallenge.TLSStatement(v.cfg.Genesis, v.cfg.Account, v.tlsKey, expires)),
		},
	}
	return message, nil
}

func (v *Validator) refuse(p *pending, reason string) error {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.settle(p, false, reason, nil, nil)
	return status.Error(codes.InvalidArgument, reason)
}

// readAnswer turns the message into an answer, refusing hashes of another size.
func readAnswer(message *storagev1.ChallengeAnswer) (storagechallenge.Answer, bool) {
	answer := storagechallenge.Answer{Leaf: message.GetLeaf(), BlobLeaves: message.GetBlobLeaves()}
	for _, hash := range message.GetBlobPath() {
		if len(hash) != len(Hash{}) {
			return answer, false
		}
		answer.BlobPath = append(answer.BlobPath, Hash(hash))
	}
	for _, step := range message.GetPath() {
		if len(step.GetHash()) != len(Hash{}) {
			return answer, false
		}
		answer.Path = append(answer.Path, storagechallenge.Step{
			Hash: Hash(step.Hash), Leaves: step.Leaves, Left: step.Left,
		})
	}
	return answer, message != nil
}
