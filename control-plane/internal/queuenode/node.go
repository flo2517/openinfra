// Package queuenode is the loopback queue node of ADR-060 Amendment 2.
//
// The Agent is the only tenant-facing listener. It forwards the original
// signed request to this node over loopback, and this node runs the same
// checks again (ADR-060 §3): the caller signature (ADR-067, package callerauth),
// freshness, the method the request was signed for, the lease consumer on
// finalized chain state, and for Append the composite producer signature
// (ADR-050, package compositesig) against the producer's short id.
//
// The node is off by default. It listens only on a loopback address and holds
// no Control Plane credential (ADR-060 §8). No endpoint is exposed to tenants
// from this package: the Agent gate (C5 to C7) is a separate change.
package queuenode

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"time"

	"github.com/openinfra/network/internal/callerauth"
	"github.com/openinfra/network/internal/compositesig"
	"github.com/openinfra/network/internal/queueentry"
	"github.com/openinfra/network/internal/queuestore"
)

// Method names the signed requests must carry. Each route accepts exactly one.
const (
	MethodAppend      = "queue.Append"
	MethodReceive     = "queue.Receive"
	MethodAck         = "queue.Ack"
	MethodDeadLetters = "queue.DeadLetters"
)

// maxBody bounds a request body. A 256 KiB entry bound is enforced by the
// store; this bound includes JSON and base64 overhead.
const maxBody = 1 << 20

// LeaseChecker reads the consumer of a lease from finalized chain state. The
// production implementation is a bounded chain reader with the node's own RPC
// configuration; tests inject a fake.
type LeaseChecker interface {
	Consumer(leaseID uint64) ([32]byte, bool)
}

// Config configures the node. The zero value is disabled.
type Config struct {
	// Enabled must be true for Start to bind anything (E6).
	Enabled bool
	// ListenAddr must be a loopback address such as 127.0.0.1:0.
	ListenAddr string
	Store      *queuestore.Store
	Leases     LeaseChecker
	// Genesis is the chain's genesis hash (no cross-chain replay).
	Genesis [32]byte
	// Provider is the receiving Agent's provider account (audience).
	Provider [32]byte
	// ReplayDir holds the replay cache for Receive and Ack. It must be set;
	// the cache survives restarts (ADR-060 Amendment 2 follow-up).
	ReplayDir string
	// Now is injected for tests. Nil means time.Now.
	Now func() time.Time
}

// Node serves the four queue operations over loopback HTTP.
type Node struct {
	cfg      Config
	replay   *replayCache
	listener net.Listener
	server   *http.Server
}

var (
	ErrDisabled    = errors.New("queuenode: disabled (ADR-060 Amendment 2: off by default)")
	ErrNotLoopback = errors.New("queuenode: listen address must be loopback")
	ErrNoStore     = errors.New("queuenode: store and lease checker are required")
	ErrNoReplayDir = errors.New("queuenode: a replay directory is required")
)

// New validates the config and returns a node that is not yet listening.
func New(cfg Config) (*Node, error) {
	if !cfg.Enabled {
		return nil, ErrDisabled
	}
	if cfg.Store == nil || cfg.Leases == nil {
		return nil, ErrNoStore
	}
	host, _, err := net.SplitHostPort(cfg.ListenAddr)
	if err != nil {
		return nil, fmt.Errorf("queuenode: listen address: %w", err)
	}
	ip := net.ParseIP(host)
	if ip == nil || !ip.IsLoopback() {
		return nil, ErrNotLoopback
	}
	if cfg.ReplayDir == "" {
		return nil, ErrNoReplayDir
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	rc, err := openReplayCache(cfg.ReplayDir, uint64(cfg.Now().Unix()))
	if err != nil {
		return nil, fmt.Errorf("queuenode: replay cache: %w", err)
	}
	return &Node{cfg: cfg, replay: rc}, nil
}

// Start binds the loopback listener and serves in the background.
func (n *Node) Start() error {
	ln, err := net.Listen("tcp", n.cfg.ListenAddr)
	if err != nil {
		return err
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/queue/append", n.handle(MethodAppend, n.doAppend))
	mux.HandleFunc("/queue/receive", n.handle(MethodReceive, n.doReceive))
	mux.HandleFunc("/queue/ack", n.handle(MethodAck, n.doAck))
	mux.HandleFunc("/queue/dead-letters", n.handle(MethodDeadLetters, n.doDeadLetters))
	n.listener = ln
	n.server = &http.Server{Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	go func() { _ = n.server.Serve(ln) }()
	return nil
}

// Addr returns the bound address after Start.
func (n *Node) Addr() string {
	if n.listener == nil {
		return ""
	}
	return n.listener.Addr().String()
}

// Close stops the listener.
func (n *Node) Close() error {
	if n.server != nil {
		_ = n.server.Close()
	}
	if n.replay != nil {
		return n.replay.close()
	}
	return nil
}

// envelope carries the signed request. Headers hold the request fields; the
// body is the raw operation body whose hash the signature covers.
type envelope struct {
	req  callerauth.Request
	body []byte
}

func parseEnvelope(r *http.Request) (envelope, error) {
	body, err := io.ReadAll(io.LimitReader(r.Body, maxBody+1))
	if err != nil {
		return envelope{}, err
	}
	if len(body) > maxBody {
		return envelope{}, errors.New("body too large")
	}
	var req callerauth.Request
	req.Method = r.Header.Get("X-OI-Method")
	if err := hexInto(req.Account[:], r.Header.Get("X-OI-Account")); err != nil {
		return envelope{}, errors.New("bad account")
	}
	if err := hexInto(req.Provider[:], r.Header.Get("X-OI-Provider")); err != nil {
		return envelope{}, errors.New("bad provider")
	}
	if err := hexInto(req.Nonce[:], r.Header.Get("X-OI-Nonce")); err != nil {
		return envelope{}, errors.New("bad nonce")
	}
	if err := hexInto(req.BodyHash[:], r.Header.Get("X-OI-Body-Hash")); err != nil {
		return envelope{}, errors.New("bad body hash")
	}
	if err := parseU64(&req.LeaseID, r.Header.Get("X-OI-Lease-ID")); err != nil {
		return envelope{}, errors.New("bad lease id")
	}
	if err := parseU64(&req.ExpiresAt, r.Header.Get("X-OI-Expires-At")); err != nil {
		return envelope{}, errors.New("bad expiry")
	}
	sig, err := hexBytes(r.Header.Get("X-OI-Signature"))
	if err != nil {
		return envelope{}, errors.New("bad signature encoding")
	}
	req.Signature = sig
	return envelope{req: req, body: body}, nil
}

// handle runs the checks every route shares: the method the request is for
// must be this route's method (E5), the request must be fresh, the caller
// signature must verify over the body and the node's genesis and provider
// (E1), and only then is the operation run.
func (n *Node) handle(method string, op func(envelope) (any, int, error)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "POST only", http.StatusMethodNotAllowed)
			return
		}
		env, err := parseEnvelope(r)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if env.req.Method != method {
			http.Error(w, "request was signed for a different method", http.StatusForbidden)
			return
		}
		if env.req.Provider != n.cfg.Provider {
			http.Error(w, "request is for a different provider", http.StatusForbidden)
			return
		}
		if uint64(n.cfg.Now().Unix()) >= env.req.ExpiresAt {
			http.Error(w, "request expired", http.StatusForbidden)
			return
		}
		if err := callerauth.Verify(env.req, n.cfg.Genesis, env.body); err != nil {
			http.Error(w, err.Error(), http.StatusForbidden)
			return
		}
		if replayRoutes[method] {
			now := uint64(n.cfg.Now().Unix())
			if err := n.replay.take(replayKey(env.req), env.req.ExpiresAt, now); err != nil {
				code := http.StatusInternalServerError
				if errors.Is(err, ErrReplayed) {
					code = http.StatusForbidden
				}
				http.Error(w, err.Error(), code)
				return
			}
		}
		out, code, err := op(env)
		if err != nil {
			http.Error(w, err.Error(), code)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(code)
		_ = json.NewEncoder(w).Encode(out)
	}
}

type appendBody struct {
	QueueID           []byte   `json:"queue_id"`
	ProducerKey       [32]byte `json:"producer_key"`
	Sequence          uint64   `json:"sequence"`
	PrevEntryHash     [32]byte `json:"prev_entry_hash"`
	Group             []byte   `json:"group"`
	PayloadHash       [32]byte `json:"payload_hash"`
	CiphertextHash    [32]byte `json:"ciphertext_hash"`
	Deadline          uint64   `json:"deadline"`
	CompositePublic   []byte   `json:"composite_public_key"`
	ProducerSignature []byte   `json:"producer_signature"`
	Ciphertext        []byte   `json:"ciphertext"`
}

func (n *Node) doAppend(env envelope) (any, int, error) {
	var b appendBody
	if err := json.Unmarshal(env.body, &b); err != nil {
		return nil, http.StatusBadRequest, err
	}
	e := queueentry.Entry{
		QueueID: b.QueueID, ProducerKey: b.ProducerKey, Sequence: b.Sequence,
		PrevEntryHash: b.PrevEntryHash, Group: b.Group, PayloadHash: b.PayloadHash,
		CiphertextHash: b.CiphertextHash, Deadline: b.Deadline,
	}
	if err := e.Validate(); err != nil {
		return nil, http.StatusBadRequest, err
	}
	// E3: the full composite key must hash to the producer's short id.
	if compositesig.ShortID(b.CompositePublic) != b.ProducerKey {
		return nil, http.StatusForbidden, errors.New("producer key does not match the composite public key")
	}
	core, err := queueentry.CoreBytes(e)
	if err != nil {
		return nil, http.StatusBadRequest, err
	}
	// E2: a missing or short component fails here.
	if err := compositesig.Verify(b.CompositePublic, "openinfra-queue-entry-v1", core, b.ProducerSignature); err != nil {
		return nil, http.StatusForbidden, err
	}
	if err := n.cfg.Store.Append(e, b.ProducerSignature, b.Ciphertext); err != nil {
		switch {
		case errors.Is(err, queuestore.ErrAlreadyStored):
			return map[string]string{"result": "already_stored"}, http.StatusOK, nil
		case errors.Is(err, queuestore.ErrFork):
			return nil, http.StatusConflict, err
		case errors.Is(err, queuestore.ErrResourceExhausted):
			return nil, http.StatusTooManyRequests, err
		default:
			return nil, http.StatusInternalServerError, err
		}
	}
	return map[string]string{"result": "stored"}, http.StatusOK, nil
}

type receiveBody struct {
	QueueID          []byte   `json:"queue_id"`
	ProducerKey      [32]byte `json:"producer_key"`
	VisibilityBlocks uint64   `json:"visibility_blocks"`
	MaxReceives      uint32   `json:"max_receives"`
}

// leaseConsumer enforces E4: the caller must be the lease's consumer on
// finalized chain state, even when the gate passed.
func (n *Node) leaseConsumer(req callerauth.Request) error {
	consumer, ok := n.cfg.Leases.Consumer(req.LeaseID)
	if !ok || consumer != req.Account {
		return errors.New("caller is not the consumer of this lease")
	}
	return nil
}

func (n *Node) doReceive(env envelope) (any, int, error) {
	var b receiveBody
	if err := json.Unmarshal(env.body, &b); err != nil {
		return nil, http.StatusBadRequest, err
	}
	if err := n.leaseConsumer(env.req); err != nil {
		return nil, http.StatusForbidden, err
	}
	st, err := n.cfg.Store.Receive(b.QueueID, b.ProducerKey, env.req.Account, b.VisibilityBlocks, b.MaxReceives)
	if err != nil {
		return nil, http.StatusNotFound, err
	}
	return st, http.StatusOK, nil
}

type ackBody struct {
	QueueID     []byte   `json:"queue_id"`
	ProducerKey [32]byte `json:"producer_key"`
	Sequence    uint64   `json:"sequence"`
}

func (n *Node) doAck(env envelope) (any, int, error) {
	var b ackBody
	if err := json.Unmarshal(env.body, &b); err != nil {
		return nil, http.StatusBadRequest, err
	}
	if err := n.leaseConsumer(env.req); err != nil {
		return nil, http.StatusForbidden, err
	}
	if err := n.cfg.Store.Ack(b.QueueID, b.ProducerKey, env.req.Account, b.Sequence); err != nil {
		return nil, http.StatusNotFound, err
	}
	return map[string]string{"result": "acked"}, http.StatusOK, nil
}

type deadLettersBody struct {
	QueueID     []byte   `json:"queue_id"`
	ProducerKey [32]byte `json:"producer_key"`
}

func (n *Node) doDeadLetters(env envelope) (any, int, error) {
	var b deadLettersBody
	if err := json.Unmarshal(env.body, &b); err != nil {
		return nil, http.StatusBadRequest, err
	}
	if err := n.leaseConsumer(env.req); err != nil {
		return nil, http.StatusForbidden, err
	}
	seqs := n.cfg.Store.DeadLetters(b.QueueID, b.ProducerKey, env.req.Account)
	return map[string][]uint64{"sequences": seqs}, http.StatusOK, nil
}

// Helpers.

func hexInto(dst []byte, s string) error {
	b, err := hexBytes(s)
	if err != nil {
		return err
	}
	if len(b) != len(dst) {
		return errors.New("wrong length")
	}
	copy(dst, b)
	return nil
}

func hexBytes(s string) ([]byte, error) {
	var out []byte
	if len(s)%2 != 0 {
		return nil, errors.New("odd hex length")
	}
	for i := 0; i < len(s); i += 2 {
		var v byte
		for _, c := range []byte{s[i], s[i+1]} {
			v <<= 4
			switch {
			case c >= '0' && c <= '9':
				v |= c - '0'
			case c >= 'a' && c <= 'f':
				v |= c - 'a' + 10
			case c >= 'A' && c <= 'F':
				v |= c - 'A' + 10
			default:
				return nil, errors.New("bad hex")
			}
		}
		out = append(out, v)
	}
	return out, nil
}

func parseU64(dst *uint64, s string) error {
	var v uint64
	if s == "" {
		return errors.New("empty")
	}
	for _, c := range []byte(s) {
		if c < '0' || c > '9' {
			return errors.New("not a number")
		}
		v = v*10 + uint64(c-'0')
	}
	*dst = v
	return nil
}
