// Package queuenode is the loopback queue node of ADR-060 Amendment 2.
//
// The Agent is the only tenant-facing listener. It forwards the original
// signed gRPC request to this node over loopback, and this node runs the same
// checks again (ADR-060 §3): the caller signature over the exact gRPC frame
// (ADR-067, package callerauth), freshness, the RPC path the request was signed
// for, the lease consumer on finalized chain state, and for Append the composite
// producer signature (ADR-050, package compositesig) against the producer's
// short id.
//
// The wire is protobuf (protocol/proto/openinfra/queue/v1). The node keeps the
// message bytes it receives and rebuilds the gRPC frame from them (1-byte
// compression flag, 4-byte big-endian length, message), so the signature is
// checked over the same bytes the caller signed. A caller that encodes its
// message non-canonically has the Agent re-encode it, and the node then refuses
// the signature. That fails closed.
//
// The node is off by default. It listens only on a loopback address and holds
// no Control Plane credential (ADR-060 §8). No endpoint is exposed to tenants
// from this package: the Agent gate (C5 to C7) is a separate change.
package queuenode

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"github.com/openinfra/network/internal/queueregistry"
	"log"
	"math"
	"net"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/encoding"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"

	"github.com/openinfra/network/internal/callerauth"
	"github.com/openinfra/network/internal/compositesig"
	"github.com/openinfra/network/internal/queueentry"
	"github.com/openinfra/network/internal/queuereplica"
	"github.com/openinfra/network/internal/queuestore"
	queuev1 "github.com/openinfra/network/protocol/generated/go/queue/v1"
)

// The RPC paths. The caller signs the path (ADR-067), so each route accepts
// exactly the one path it serves.
const (
	ServiceName            = "openinfra.queue.v1.QueueService"
	PathAppend             = "/" + ServiceName + "/Append"
	PathReplicaCertificate = "/" + ServiceName + "/ReplicaCertificate"
	PathReceive            = "/" + ServiceName + "/Receive"
	PathAck                = "/" + ServiceName + "/Ack"
	PathDeadLetters        = "/" + ServiceName + "/DeadLetters"
	PathDeadLetterRead     = "/" + ServiceName + "/DeadLetterRead"
	PathRepairAnswer       = "/" + ServiceName + "/RepairAnswer"
	PathRepairRead         = "/" + ServiceName + "/RepairRead"
	PathSettledState       = "/" + ServiceName + "/SettledState"
	appendContext          = "openinfra-queue-entry-v1"
	maxMessageBytes        = 1 << 20
	frameHeaderBytes       = 5
)

// Caller metadata headers, as the Agent gate forwards them (see authz.rs).
const (
	hdrAccount   = "x-openinfra-caller-account"
	hdrProvider  = "x-openinfra-caller-provider"
	hdrLeaseID   = "x-openinfra-caller-lease-id"
	hdrNonce     = "x-openinfra-caller-nonce"
	hdrExpiresAt = "x-openinfra-caller-expires-at"
	hdrSignature = "x-openinfra-caller-signature"
)

// replayPaths are the operations that consume a signed request.
var replayPaths = map[string]bool{PathReceive: true, PathAck: true}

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
	// Limits bound a node that listens beyond loopback: connections, handshake time, streams.
	Limits ConnLimits
	// PublicListen is the separate, off-by-default option to listen beyond loopback (ADR-084 Amendment 3, QG123).
	// Its limits and load test come first (QG96). It needs TLS as well.
	PublicListen bool
	// ListenAddr is a loopback address such as 127.0.0.1:0, served in plain TCP. Any other address needs TLS
	// (ADR-084 Amendment 3): TLS must then be set.
	ListenAddr string
	// TLS is the listener's TLS 1.3 configuration (queuetls.ServerConfig). Nil on loopback.
	TLS    *tls.Config
	Store  *queuestore.Store
	Leases LeaseChecker
	// AccountKey returns the key in force for an account at the finalized head: the present key when the
	// account has rotated, the account itself otherwise. Nil checks the account bytes.
	AccountKey func(account [32]byte) ([32]byte, error)
	// ProducerKeyRetired reports whether a producer's classic (Ed25519) key is no longer in force for its account at
	// the finalized head: it was rotated out, or its account has a different present key. A new entry from such a
	// producer is refused at once (QG234); stored entries stay readable. An unreadable chain is an error. Nil means
	// no check, for tests only: the queue node command always sets it.
	ProducerKeyRetired func(ctx context.Context, classic [32]byte) (bool, error)
	// Genesis is the chain's genesis hash (no cross-chain replay).
	Genesis [32]byte
	// Provider is the receiving Agent's provider account (audience).
	Provider [32]byte
	// ReplayDir holds the replay cache for Receive and Ack. It must be set;
	// the cache survives restarts.
	ReplayDir string
	// Now is injected for tests. Nil means time.Now.
	Now func() time.Time
	// MaxQueueBytes is the most this node accepts for one queue, and MaxTotalBytes the most for all queues
	// together, counting what it has promised (the owners' sizes). A queue is admitted only when both hold
	// after it. Zero refuses every queue: a node with no size set serves nothing.
	MaxQueueBytes int64
	MaxTotalBytes int64
	// Admissions holds the queues the node has admitted (ADR-073 policy
	// amendment). A nil store refuses every queue: nothing is served unadmitted.
	Admissions AdmissionStore
	// Registry is the chain read behind the admission and its freshness check.
	// A failed read refuses.
	Registry queueregistry.Chain
	// Signer signs this node's confirmations (ADR-084 amendment 1). Nil: replies are
	// unsigned and never vote.
	Signer *queuereplica.NodeSigner
	// Certificate is the provider's certificate for Signer's key, served by
	// ReplicaCertificate. Nil: not served.
	Certificate *queuereplica.Certificate
	// Repair, when set, starts the repair of chains this node is behind on (QG56).
	Repair *AutoRepair
	// PresentKey reads a provider's present key at the finalized head (ADR-049 Amendment 6). A repair
	// request is refused when it cannot be read.
	PresentKey func(ctx context.Context, account [32]byte) ([32]byte, error)
}

// AdmissionStore returns the admission for a queue, if the owner has handed
// its policy to this node and the node has checked it.
type AdmissionStore interface {
	Admitted(queueID []byte) (*queueregistry.Admitted, bool)
}

// admit returns the current admission for queueID, or refuses.
func (n *Node) admit(queueID []byte) (*queueregistry.Admitted, error) {
	a, err := n.lookupAdmission(queueID)
	if err != nil {
		return nil, err
	}
	if err := n.currentAdmission(queueID, a); err != nil {
		return nil, err
	}
	return a, nil
}

// lookupAdmission finds the queue's admission in memory. It reads no chain.
func (n *Node) lookupAdmission(queueID []byte) (*queueregistry.Admitted, error) {
	if n.cfg.Admissions == nil || n.cfg.Registry == nil {
		return nil, errors.New("no queue admission is configured")
	}
	a, ok := n.cfg.Admissions.Admitted(queueID)
	if !ok {
		return nil, errors.New("queue is not admitted to this node")
	}
	return a, nil
}

// currentAdmission confirms the admission against the chain and sizes the queue on this node. It reads the
// chain (one finalized height, then a renewal when due), so callers run it only after the caller is known to be
// listed; a refusal from the in-memory list costs no read.
func (n *Node) currentAdmission(queueID []byte, a *queueregistry.Admitted) error {
	if err := a.Current(n.cfg.Registry); err != nil {
		return err
	}
	n.cfg.Store.SetQueueProducers(queueID, len(a.Policy.Producers))
	n.cfg.Store.SetQueueRetentionDays(queueID, a.Policy.RetentionDays)
	return n.ReserveQueue(queueID, a.Policy.MaxBytes)
}

// ErrNoRoom is a refusal at admission: the queue's size does not fit this node's own settings, or the policy
// states none. It is refused before the first entry, never in the middle of a queue.
var ErrNoRoom = errors.New("queuenode: no room for the queue")

// ReserveQueue admits a queue's size on this node. It is ReserveQueueAt without the closed report.
func (n *Node) ReserveQueue(queueID []byte, policyBytes uint64) error {
	_, err := n.ReserveQueueAt(queueID, policyBytes)
	return err
}

// ReserveQueueAt admits a queue's size on this node and reports whether the queue is closed. A queue that does
// not fit is refused (ErrNoRoom) before it stores anything. A queue this node already holds entries for does
// not stop serving: it is closed instead, which keeps its reads and acknowledgements and refuses new entries
// (closed is true). A lower size stops new entries only; stored entries are never deleted for it. A raised
// size needs room in the node's total; without it the raise is not granted and the size stays as it was.
func (n *Node) ReserveQueueAt(queueID []byte, policyBytes uint64) (closed bool, err error) {
	if policyBytes == 0 {
		return false, fmt.Errorf("%w: the policy states no size", ErrNoRoom)
	}
	if policyBytes > math.MaxInt64 || n.cfg.MaxQueueBytes <= 0 || n.cfg.MaxTotalBytes <= 0 {
		return false, fmt.Errorf("%w: the size is larger than this node accepts or this node has no size set", ErrNoRoom)
	}
	want := int64(policyBytes)
	n.promMu.Lock()
	defer n.promMu.Unlock()
	if n.promised == nil {
		n.promised = map[string]int64{}
	}
	key := hex.EncodeToString(queueID)
	old, reserved := n.promised[key]
	held := n.cfg.Store.QueueBytes(queueID)
	// refuse is what happens when the queue does not fit: a queue with entries stays open for reads and
	// acknowledgements, and a queue with none is refused.
	refuse := func(reason error) (bool, error) {
		if held == 0 {
			// Nothing stored: the queue is not served, and what it promised is released.
			delete(n.promised, key)
			n.cfg.Store.SetQueueLimit(queueID, 0)
			return false, fmt.Errorf("%w: %v", ErrNoRoom, reason)
		}
		n.promised[key] = held
		n.cfg.Store.SetQueueLimit(queueID, held)
		return true, nil
	}
	if want > n.cfg.MaxQueueBytes {
		return refuse(fmt.Errorf("the queue asks for %d bytes, this node accepts at most %d per queue", want, n.cfg.MaxQueueBytes))
	}
	// The node keeps room for what the queue holds, even above its size: lowering a size frees nothing that
	// is still on disk. The append limit is still the size the owner states.
	keep := want
	if held > keep {
		keep = held
	}
	if keep > old {
		var total int64
		for _, v := range n.promised {
			total += v
		}
		if free := n.cfg.MaxTotalBytes - total; keep-old > free {
			if reserved {
				// A raise without room is not granted: the queue keeps the size it had.
				return false, nil
			}
			return refuse(fmt.Errorf("the queue asks for %d more bytes, this node has %d left for all queues", want-old, free))
		}
	}
	n.promised[key] = keep
	n.cfg.Store.SetQueueLimit(queueID, want)
	return false, nil
}

// admitError maps an admission failure to its status. A chain that cannot be
// read is an outage: the sender may retry, so it is Unavailable. Any other
// admission failure is a refusal: PermissionDenied.
func admitError(err error) error {
	if errors.Is(err, queueregistry.ErrChainUnreadable) {
		return status.Error(codes.Unavailable, err.Error())
	}
	if errors.Is(err, ErrNoRoom) {
		return status.Error(codes.ResourceExhausted, err.Error())
	}
	return status.Error(codes.PermissionDenied, err.Error())
}

// limitOrAdmitError keeps a read limit's own code, so the sender retries : a busy chain read is
// Unavailable and a read budget that is spent is ResourceExhausted. Any other failure maps by admitError.
func limitOrAdmitError(err error) error {
	if _, isStatus := status.FromError(err); isStatus {
		return err
	}
	return admitError(err)
}

// producerKeyInForce refuses a new entry whose producer's classic key is no longer in force (QG234). The classic
// key is the first 32 bytes of the composite public key. The answer is kept for readCacheTTL, as the caller's key
// reads are, so a sender pays about one read per window, and a stolen key that was rotated out can write for at
// most that window. A chain that cannot be read refuses (Unavailable).
func (n *Node) producerKeyInForce(caller callerauth.Request, compositePub []byte) error {
	if n.cfg.ProducerKeyRetired == nil {
		return nil
	}
	if len(compositePub) < ed25519.PublicKeySize {
		return errors.New("producer key is too short")
	}
	var classic [32]byte
	copy(classic[:], compositePub[:ed25519.PublicKeySize])
	retired, err := n.retiredCache.get(n.cfg.Now(), classic, n.readSlots,
		func() error { return n.spendRead(caller) },
		func() (bool, error) {
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			r, err := n.cfg.ProducerKeyRetired(ctx, classic)
			if err != nil {
				return false, fmt.Errorf("%w: the producer's key cannot be checked: %v", queueregistry.ErrChainUnreadable, err)
			}
			return r, nil
		})
	if err != nil {
		return err
	}
	if retired {
		return errors.New("the producer's key is no longer in force for its account; the entry is refused")
	}
	return nil
}

// admitProducer is the Append check: the entry's producer must be listed. The list is checked in memory first, so
// an unlisted producer costs no chain read.
func (n *Node) admitProducer(queueID, compositePub []byte) error {
	a, err := n.listedProducer(queueID, compositePub)
	if err != nil {
		return err
	}
	return n.currentAdmission(queueID, a)
}

// listedProducer finds the queue's admission and refuses a producer it does not list. It reads no chain.
func (n *Node) listedProducer(queueID, compositePub []byte) (*queueregistry.Admitted, error) {
	a, err := n.lookupAdmission(queueID)
	if err != nil {
		return nil, err
	}
	if !a.AllowsProducer(compositePub) {
		return nil, errors.New("producer is not listed for this queue")
	}
	return a, nil
}

// admitConsumer is the check for Receive, Ack and DeadLetters: the caller must
// be a listed consumer. As with admitProducer, the list comes first.
func (n *Node) admitConsumer(queueID []byte, account [32]byte) error {
	a, err := n.lookupAdmission(queueID)
	if err != nil {
		return err
	}
	if !a.AllowsConsumer(account) {
		return errNotAReader
	}
	return n.currentAdmission(queueID, a)
}

// Node serves the four queue operations over loopback gRPC.
type Node struct {
	cfg Config
	// cert is the replica certificate the node uses now: it starts as Config.Certificate and is
	// replaced by RenewCertificate, so a renewal needs no restart.
	cert atomic.Pointer[queuereplica.Certificate]
	// replicaCerts bounds ReplicaCertificate per node: the route has no caller to limit by (ADR-084 Amendment 3).
	replicaCerts windowLimiter
	replay       *replayCache
	listener     net.Listener
	server       *grpc.Server
	// failed receives the error that ends serving while the node is open: the listener failed for good. Failed
	// returns it, so the process can stop rather than stay up and answer nobody.
	failed chan error
	// closed is set by Close, before the server stops, so a stop is not reported as a failure.
	closed atomic.Bool
	held   queryLimiter
	// autoRepair is the self-started repair for chains this node is behind on (QG56), when configured.
	autoRepair *AutoRepair
	// repairLimit bounds the repair routes per caller and per node (QG83).
	repairLimit repairLimits
	// presents caches the members' present keys for the repair certificate check (chain reads are bounded).
	presents presentCache
	// sourceReads, leaseCache and keyCache bound and keep the chain reads a caller causes (QG199).
	sourceReads sourceLimits
	leaseCache  readCache[uint64, leaseAnswer]
	keyCache    readCache[[32]byte, [32]byte]
	// retiredCache keeps whether a producer's classic key is retired (QG234), read under the same limits.
	retiredCache readCache[[32]byte, bool]
	readSlots    chan struct{}
	// gate serializes the Append deadline check with its write, and the
	// held-entry query's height read with its lookup (QR3), so a query never
	// sees a height newer than the entries it looks at.
	gate  sync.Mutex
	floor *heightFloor
	// promised is what this node has promised each queue (its owner's size), by queue id in hex.
	promMu   sync.Mutex
	promised map[string]int64
}

var (
	ErrDisabled    = errors.New("queuenode: disabled (ADR-060 Amendment 2: off by default)")
	ErrNotLoopback = errors.New("queuenode: listen address must be loopback")
	ErrNoStore     = errors.New("queuenode: store and lease checker are required")
	ErrNoReplayDir = errors.New("queuenode: a replay directory is required")
)

// rawCodec is the node's codec. Unmarshal into *[]byte keeps the exact message
// bytes; a proto message is handled normally. The name is "proto" so the
// default client encoding is accepted.
type rawCodec struct{}

func (rawCodec) Name() string { return "proto" }

func (rawCodec) Marshal(v any) ([]byte, error) {
	switch m := v.(type) {
	case []byte:
		return m, nil
	case proto.Message:
		return proto.Marshal(m)
	}
	return nil, fmt.Errorf("queuenode: cannot marshal %T", v)
}

func (rawCodec) Unmarshal(data []byte, v any) error {
	switch m := v.(type) {
	case *[]byte:
		*m = append([]byte(nil), data...)
		return nil
	case proto.Message:
		return proto.Unmarshal(data, m)
	}
	return fmt.Errorf("queuenode: cannot unmarshal into %T", v)
}

// RawCodec returns the codec clients must use to call the node with raw
// message bytes. The default proto codec is equivalent for proto messages.
func RawCodec() encoding.Codec { return rawCodec{} }

// checkListenAddr refuses an address beyond loopback unless the separate PublicListen option and TLS are both
// given (ADR-084 Amendment 3, QG123).
func checkListenAddr(cfg Config) error {
	host, _, err := net.SplitHostPort(cfg.ListenAddr)
	if err != nil {
		return fmt.Errorf("queuenode: listen address: %w", err)
	}
	ip := net.ParseIP(host)
	if (ip == nil || !ip.IsLoopback()) && (!cfg.PublicListen || cfg.TLS == nil) {
		return ErrNotLoopback
	}
	return nil
}

// New validates the config and returns a node that is not yet listening.
func New(cfg Config) (*Node, error) {
	if !cfg.Enabled {
		return nil, ErrDisabled
	}
	if cfg.Store == nil || cfg.Leases == nil {
		return nil, ErrNoStore
	}
	if cfg.Signer != nil {
		// QG34: the tips and the key live apart from the store, so an old store copy
		// cannot bring its own tips back.
		if dir, state := cfg.Store.Dirs(); dir == state {
			return nil, ErrSharedStateDir
		}
	}
	if cfg.Signer != nil && cfg.Certificate != nil {
		now := time.Now()
		if cfg.Now != nil {
			now = cfg.Now()
		}
		if err := checkCertificate(cfg.Certificate, cfg.Signer.PublicKey(), cfg.Genesis, cfg.Provider, now); err != nil {
			return nil, err
		}
		if left := time.Unix(int64(cfg.Certificate.NotAfter), 0).Sub(now); left < 48*time.Hour {
			log.Printf("queuenode: the replica certificate ends in %s; renew it or the node stops voting", left.Round(time.Minute))
		}
	}
	if err := checkListenAddr(cfg); err != nil {
		return nil, err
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
	floor, err := openHeightFloor(cfg.ReplayDir)
	if err != nil {
		return nil, fmt.Errorf("queuenode: height floor: %w", err)
	}
	n := &Node{cfg: cfg, replay: rc, floor: floor, autoRepair: cfg.Repair,
		replicaCerts: windowLimiter{max: replicaCertPerNodePerMinute}, readSlots: make(chan struct{}, maxReadsInFlight)}
	n.cert.Store(cfg.Certificate)
	return n, nil
}

// checkCertificate is the one check of a replica certificate: it names this node's key and chain and this
// provider, and it has not ended (ADR-084 Amendment 3). New and RenewCertificate both use it.
func checkCertificate(c *queuereplica.Certificate, key, genesis, provider [32]byte, now time.Time) error {
	if c.NodeKey != key || c.Genesis != genesis {
		return errors.New("queuenode: the replica certificate does not match the node's key or chain")
	}
	if c.Provider != provider {
		return errors.New("queuenode: the replica certificate names another provider")
	}
	if !now.Before(time.Unix(int64(c.NotAfter), 0)) {
		return errors.New("queuenode: the replica certificate has expired; renew it before the node starts")
	}
	return nil
}

// Certificate is the replica certificate the node uses now.
func (n *Node) Certificate() *queuereplica.Certificate { return n.cert.Load() }

// RenewCertificate switches the node to a new replica certificate, with the same checks as at start-up.
// A certificate that is refused leaves the current one in place.
func (n *Node) RenewCertificate(c *queuereplica.Certificate) error {
	if n.cfg.Signer == nil {
		return errors.New("queuenode: the node has no signer; nothing to renew")
	}
	now := time.Now()
	if n.cfg.Now != nil {
		now = n.cfg.Now()
	}
	if err := checkCertificate(c, n.cfg.Signer.PublicKey(), n.cfg.Genesis, n.cfg.Provider, now); err != nil {
		return err
	}
	n.cert.Store(c)
	return nil
}

// Start binds the loopback listener and serves in the background.
func (n *Node) Start() error {
	ln, err := net.Listen("tcp", n.cfg.ListenAddr)
	if err != nil {
		return err
	}
	// Plain TCP on loopback, TLS 1.3 everywhere else (ADR-084 Amendment 3). A node given TLS material
	// serves it only off loopback, so local tools and tests keep their plain connection.
	limits := n.cfg.Limits.withDefaults()
	if n.cfg.TLS != nil && !loopbackListen(n.cfg.ListenAddr) {
		ln = newLimitListener(ln, n.cfg.TLS, limits)
	}
	srv := grpc.NewServer(grpc.ForceServerCodec(rawCodec{}),
		grpc.MaxConcurrentStreams(limits.Streams),
		grpc.MaxRecvMsgSize(2*maxMessageBytes), grpc.MaxSendMsgSize(2*maxMessageBytes))
	srv.RegisterService(n.serviceDesc(), n)
	n.listener = ln
	n.server = srv
	n.failed = make(chan error, 1)
	go func() {
		err := srv.Serve(ln)
		if n.closed.Load() {
			return
		}
		if err == nil {
			err = errors.New("queuenode: the listener stopped serving")
		}
		select {
		case n.failed <- err:
		default:
		}
	}()
	return nil
}

// Failed delivers the error that ends serving while the node is open, once. It never delivers after Close.
func (n *Node) Failed() <-chan error { return n.failed }

// Addr returns the bound address after Start.
func (n *Node) Addr() string {
	if n.listener == nil {
		return ""
	}
	return n.listener.Addr().String()
}

// Close stops the listener and the replay cache.
func (n *Node) Close() error {
	n.closed.Store(true)
	if n.server != nil {
		n.server.Stop()
	}
	if n.replay != nil {
		return n.replay.close()
	}
	return nil
}

func (n *Node) serviceDesc() *grpc.ServiceDesc {
	return &grpc.ServiceDesc{
		ServiceName: ServiceName,
		// The node is not a generated server type: each method reads its raw
		// message bytes first, so any interface is accepted here.
		HandlerType: (*any)(nil),
		Methods: []grpc.MethodDesc{
			{MethodName: "Append", Handler: n.unary(PathAppend, n.doAppend)},
			{MethodName: "Receive", Handler: n.unary(PathReceive, n.doReceive)},
			{MethodName: "Ack", Handler: n.unary(PathAck, n.doAck)},
			{MethodName: "DeadLetters", Handler: n.unary(PathDeadLetters, n.doDeadLetters)},
			{MethodName: "DeadLetterRead", Handler: n.unary(PathDeadLetterRead, n.doDeadLetterRead)},
			{MethodName: "HeldEntry", Handler: n.heldEntryHandler()},
			{MethodName: "ReplicaCertificate", Handler: n.replicaCertificateHandler()},
			{MethodName: "RepairAnswer", Handler: n.unaryCtx(PathRepairAnswer, n.doRepairAnswer)},
			{MethodName: "RepairRead", Handler: n.unaryCtx(PathRepairRead, n.doRepairRead)},
			{MethodName: "SettledState", Handler: n.unaryCtx(PathSettledState, n.doSettledState)},
		},
	}
}

// unary runs the checks every route shares, then the operation: the RPC path
// must be this route's (E5), the request must be fresh, the caller signature
// must verify over the exact frame (E1), and a Receive or Ack must not be a
// replay. Only then does the operation run.
// maxRequestLifetimeSeconds is the Agent's ceiling on a signed request's life.
const maxRequestLifetimeSeconds = 300

func (n *Node) unary(path string, op func(msg []byte, caller callerauth.Request) (proto.Message, error)) grpc.MethodHandler {
	return n.unaryCtx(path, func(_ context.Context, msg []byte, caller callerauth.Request) (proto.Message, error) {
		return op(msg, caller)
	})
}

// unaryCtx is unary for an operation that waits on the request: the operation gets the request's context, so a
// caller that leaves stops its own wait without cancelling a chain read shared with other callers.
func (n *Node) unaryCtx(path string, op func(ctx context.Context, msg []byte, caller callerauth.Request) (proto.Message, error)) grpc.MethodHandler {
	return func(_ any, ctx context.Context, dec func(any) error, _ grpc.UnaryServerInterceptor) (any, error) {
		var msg []byte
		if err := dec(&msg); err != nil {
			return nil, status.Error(codes.InvalidArgument, "malformed message")
		}
		if len(msg) > maxMessageBytes {
			return nil, status.Error(codes.InvalidArgument, "message too large")
		}
		req, err := callerFromContext(ctx)
		if err != nil {
			return nil, status.Error(codes.PermissionDenied, err.Error())
		}
		// The signed method is the route's RPC path.
		req.Method = path
		req.Source = readSourceOf(ctx)
		if req.Provider != n.cfg.Provider {
			return nil, status.Error(codes.PermissionDenied, "request is for a different provider")
		}
		now := uint64(n.cfg.Now().Unix())
		if now >= req.ExpiresAt {
			return nil, status.Error(codes.PermissionDenied, "request expired")
		}
		// Q2: the Agent's ceiling. A request may not live longer than this, so
		// its replay record is bounded too.
		if req.ExpiresAt-now > maxRequestLifetimeSeconds {
			return nil, status.Error(codes.PermissionDenied, "request lifetime exceeds the 300 s ceiling")
		}
		frame := frameOf(msg)
		req.BodyHash = sha256.Sum256(frame)
		// Order (ADR-067): the lease first, then the key in force, then the signature, then the queue's reader list,
		// then the replay record. A refused stranger cannot fill the replay log, and an unreadable key is never a
		// fallback. Before the signature only the stored policy and the bounded lease read are used, and every
		// refusal reads the same: a caller who proved nothing causes no other chain read and learns no list.
		var queueID []byte
		if !nodeKeyRoute(path) {
			if queueID, err = queueIDOf(path, msg); err != nil {
				return nil, err
			}
			if err := n.ownersLease(req, queueID); err != nil {
				return nil, refusal(err)
			}
		}
		// A repair caller is a provider of the replica set and holds no lease: its route checks that membership
		// itself (repairCaller) against the admitted commitment.
		// The signature is checked under the key in force for the account. An account whose key cannot
		// be read is refused, not checked under the account bytes. The repair routes are signed by a node
		// key, which is not a chain identity: repairCaller ties the account to the certificate's node key,
		// so they verify under the account's own bytes and read no key (QG219).
		key := req.Account
		if n.cfg.AccountKey != nil && !nodeKeyRoute(path) {
			k, err := n.keyOf(req)
			if err != nil {
				// Read limits: a read limit keeps its own code, so the sender retries and is not told it was refused.
				if _, isStatus := status.FromError(err); isStatus {
					return nil, err
				}
				return nil, status.Error(codes.Unavailable, "the account's key in force cannot be read; refusing")
			}
			key = k
		}
		if err := callerauth.VerifyUnder(req, n.cfg.Genesis, frame, key); err != nil {
			return nil, status.Error(codes.PermissionDenied, err.Error())
		}
		if !nodeKeyRoute(path) && path != PathAppend {
			// The stored list, so that an unlisted caller costs no chain read. The operation checks the current one.
			if a, ok := n.cfg.Admissions.Admitted(queueID); !ok || !a.AllowsConsumer(req.Account) {
				return nil, status.Error(codes.PermissionDenied, errNotAReader.Error())
			}
		}
		if replayPaths[path] {
			if err := n.replay.take(replayKey(req), req.ExpiresAt, uint64(n.cfg.Now().Unix())); err != nil {
				return nil, status.Error(codes.PermissionDenied, err.Error())
			}
		}
		return op(ctx, msg, req)
	}
}

// refusal is the status of a refused call: a read limit keeps its own code, and any other refusal is PermissionDenied.
func refusal(err error) error {
	if _, isStatus := status.FromError(err); isStatus {
		return err
	}
	return status.Error(codes.PermissionDenied, err.Error())
}

// callerFromContext builds the signed request from the Agent's forwarded
// headers. Account, provider, nonce and signature are hex; lease id and expiry
// are decimal. The method and body hash are set by the caller.
func callerFromContext(ctx context.Context) (callerauth.Request, error) {
	var req callerauth.Request
	md, ok := metadata.FromIncomingContext(ctx)
	if !ok {
		return req, errors.New("no caller metadata")
	}
	get := func(k string) (string, error) {
		v := md.Get(k)
		if len(v) != 1 {
			return "", fmt.Errorf("missing or repeated %s", k)
		}
		return v[0], nil
	}
	fields := []struct {
		key string
		dst []byte
	}{
		{hdrAccount, req.Account[:]},
		{hdrProvider, req.Provider[:]},
		{hdrNonce, req.Nonce[:]},
	}
	for _, f := range fields {
		s, err := get(f.key)
		if err != nil {
			return req, err
		}
		b, err := hex.DecodeString(s)
		if err != nil || len(b) != len(f.dst) {
			return req, fmt.Errorf("bad %s", f.key)
		}
		copy(f.dst, b)
	}
	lease, err := get(hdrLeaseID)
	if err != nil {
		return req, err
	}
	if req.LeaseID, err = strconv.ParseUint(lease, 10, 64); err != nil {
		return req, fmt.Errorf("bad %s", hdrLeaseID)
	}
	exp, err := get(hdrExpiresAt)
	if err != nil {
		return req, err
	}
	if req.ExpiresAt, err = strconv.ParseUint(exp, 10, 64); err != nil {
		return req, fmt.Errorf("bad %s", hdrExpiresAt)
	}
	sig, err := get(hdrSignature)
	if err != nil {
		return req, err
	}
	if req.Signature, err = hex.DecodeString(sig); err != nil {
		return req, fmt.Errorf("bad %s", hdrSignature)
	}
	return req, nil
}

// frameOf rebuilds the gRPC frame the caller signed: an uncompressed flag, the
// 4-byte big-endian length, then the message.
func frameOf(msg []byte) []byte {
	out := make([]byte, frameHeaderBytes+len(msg))
	out[0] = 0
	binary.BigEndian.PutUint32(out[1:frameHeaderBytes], uint32(len(msg)))
	copy(out[frameHeaderBytes:], msg)
	return out
}

// doAppend stores the entry. The caller's account is not used here: an append needs a live lease of the queue's
// owner and a producer on the queue's list, and the account that signs the call proves neither. The entry's own
// producer signature is what the store keeps.
func (n *Node) doAppend(msg []byte, caller callerauth.Request) (proto.Message, error) {
	var b queuev1.AppendRequest
	if err := proto.Unmarshal(msg, &b); err != nil {
		return nil, status.Error(codes.InvalidArgument, err.Error())
	}
	if err := n.admitProducer(b.QueueId, b.CompositePublicKey); err != nil {
		return nil, admitError(err)
	}
	e, err := entryOf(&b)
	if err != nil {
		return nil, status.Error(codes.InvalidArgument, err.Error())
	}
	// E3: the full composite key must hash to the producer's short id.
	if compositesig.ShortID(b.CompositePublicKey) != e.ProducerKey {
		return nil, status.Error(codes.PermissionDenied, "producer key does not match the composite public key")
	}
	core, err := queueentry.CoreBytes(e)
	if err != nil {
		return nil, status.Error(codes.InvalidArgument, err.Error())
	}
	// E2: a missing or short component fails here.
	if err := compositesig.Verify(b.CompositePublicKey, appendContext, core, b.ProducerSignature); err != nil {
		return nil, status.Error(codes.PermissionDenied, err.Error())
	}
	// QG234, after the signature: junk that fails it costs no chain read.
	if err := n.producerKeyInForce(caller, b.CompositePublicKey); err != nil {
		return nil, limitOrAdmitError(err)
	}
	n.gate.Lock()
	defer n.gate.Unlock()
	// ADR-060 Amendment 4: an entry whose deadline is at or below the finalized
	// height is refused. No node can accept it after that, which is what makes
	// an abandon of a pending entry final. The height is the floor (QR3).
	height, err := n.finalHeight()
	if err != nil {
		return nil, status.Error(codes.Unavailable, "the finalized height cannot be read; refusing")
	}
	if e.Deadline <= height {
		return nil, status.Error(codes.FailedPrecondition, "the entry's deadline has passed")
	}
	resp := &queuev1.AppendResponse{Result: "stored"}
	if err := n.cfg.Store.Append(e, b.ProducerSignature, b.Ciphertext); err != nil {
		switch {
		case errors.Is(err, queuestore.ErrAlreadyStored):
			resp.Result = "already_stored"
		case errors.Is(err, queuestore.ErrFork):
			return nil, status.Error(codes.AlreadyExists, err.Error())
		case errors.Is(err, queuestore.ErrSkipsTip):
			// A sequence past the next one: this replica is behind. It asks for the gap itself.
			if n.autoRepair != nil {
				n.autoRepair.Note(e.QueueID, e.ProducerKey, e.Sequence)
			}
			return nil, status.Error(codes.FailedPrecondition, "this replica is behind; repair is under way")
		case errors.Is(err, queuestore.ErrResourceExhausted):
			return nil, status.Error(codes.ResourceExhausted, err.Error())
		default:
			return nil, status.Error(codes.Internal, err.Error())
		}
	}
	// QG30: the entry is durable because the store returned nil (its Append fsyncs
	// before it answers) or already held it, and caught up because the store says
	// so. The node passes these answers on; it decides neither.
	n.signConfirmation(resp, e)
	return resp, nil
}

// signConfirmation fills the signed fields of an append reply. Without a signer, or
// when the node may not confirm, the fields stay empty and the reply never votes.
func (n *Node) signConfirmation(resp *queuev1.AppendResponse, e queueentry.Entry) {
	cert := n.cert.Load()
	if n.cfg.Signer == nil || cert == nil {
		// Without the certificate the node does not know which provider it signs for (QG47).
		return
	}
	if uint64(n.cfg.Now().Unix()) >= cert.NotAfter {
		// The certificate has ended while the node runs: it stops voting (the start check refuses an expired one).
		return
	}
	hash, err := queueentry.EntryHash(e)
	if err != nil {
		return
	}
	st, sig, err := n.cfg.Signer.SignConfirmation(n.cfg.Genesis, cert.Provider, hash, e.Sequence, true, n.cfg.Store.CaughtUp())
	if err != nil {
		return
	}
	key := n.cfg.Signer.PublicKey()
	resp.ReplicaKey = key[:]
	resp.Status = uint32(st)
	resp.Signature = sig
}

// replicaCertificateHandler serves ReplicaCertificate without caller headers: the
// certificate is public, and the producer checks it against the registry itself.
func (n *Node) replicaCertificateHandler() grpc.MethodHandler {
	return func(_ any, _ context.Context, dec func(any) error, _ grpc.UnaryServerInterceptor) (any, error) {
		var msg []byte
		if err := dec(&msg); err != nil {
			return nil, status.Error(codes.InvalidArgument, "malformed message")
		}
		if len(msg) > maxMessageBytes {
			return nil, status.Error(codes.InvalidArgument, "message too large")
		}
		return n.doReplicaCertificate()
	}
}

func (n *Node) doReplicaCertificate() (proto.Message, error) {
	if !n.replicaCerts.allow(n.cfg.Now()) {
		return nil, status.Error(codes.ResourceExhausted, "too many certificate requests; try again later")
	}
	c := n.cert.Load()
	if c == nil {
		return nil, status.Error(codes.FailedPrecondition, "this node holds no replica certificate")
	}
	return &queuev1.ReplicaCertificateResponse{
		Genesis: c.Genesis[:], Provider: c.Provider[:], NodeKey: c.NodeKey[:],
		Purpose: c.Purpose, IssuedAt: c.IssuedAt, NotAfter: c.NotAfter, Signature: c.Signature[:],
	}, nil
}

// finalHeight reads the chain's finalized height and raises the floor to it.
// The caller holds n.gate.
func (n *Node) finalHeight() (uint64, error) {
	h, err := n.cfg.Registry.FinalizedHeight()
	if err != nil {
		return 0, err
	}
	return n.floor.observe(h)
}

func entryOf(b *queuev1.AppendRequest) (queueentry.Entry, error) {
	var e queueentry.Entry
	if len(b.ProducerKey) != 32 || len(b.PrevEntryHash) != 32 || len(b.PayloadHash) != 32 || len(b.CiphertextHash) != 32 {
		return e, errors.New("hash fields must be 32 bytes")
	}
	e = queueentry.Entry{
		QueueID:  b.QueueId,
		Sequence: b.Sequence,
		Group:    b.Group,
		Deadline: b.Deadline,
	}
	copy(e.ProducerKey[:], b.ProducerKey)
	copy(e.PrevEntryHash[:], b.PrevEntryHash)
	copy(e.PayloadHash[:], b.PayloadHash)
	copy(e.CiphertextHash[:], b.CiphertextHash)
	if err := e.Validate(); err != nil {
		return e, err
	}
	// The ciphertext must match its declared hash before the store sees it.
	if sha256.Sum256(b.Ciphertext) != e.CiphertextHash {
		return e, errors.New("ciphertext does not match ciphertext_hash")
	}
	return e, nil
}

func (n *Node) doReceive(msg []byte, caller callerauth.Request) (proto.Message, error) {
	var b queuev1.ReceiveRequest
	if err := proto.Unmarshal(msg, &b); err != nil {
		return nil, status.Error(codes.InvalidArgument, err.Error())
	}
	if err := n.admitReader(caller, b.QueueId); err != nil {
		return nil, err
	}
	var pk [32]byte
	copy(pk[:], b.ProducerKey)
	// Visibility zero is a read (Amendment 5, QA1): it takes no lease and counts
	// no receive, so a quorum read that delivers nothing cannot dead-letter the
	// entry. The lease is taken at the ack.
	var st queuestore.Stored
	var err error
	if b.VisibilityBlocks == 0 {
		st, err = n.cfg.Store.Peek(b.QueueId, pk, caller.Account)
	} else {
		st, err = n.cfg.Store.Receive(b.QueueId, pk, caller.Account, b.VisibilityBlocks, b.MaxReceives)
	}
	if err != nil {
		return nil, status.Error(codes.NotFound, err.Error())
	}
	return &queuev1.ReceiveResponse{
		Sequence:       st.Entry.Sequence,
		Ciphertext:     st.Ciphertext,
		Signature:      st.Signature,
		PayloadHash:    st.Entry.PayloadHash[:],
		PrevEntryHash:  st.Entry.PrevEntryHash[:],
		Group:          st.Entry.Group,
		CiphertextHash: st.Entry.CiphertextHash[:],
		Deadline:       st.Entry.Deadline,
	}, nil
}

// DeadLetterPageBytes caps the bodies in one DeadLetterRead page. A page always
// holds at least one entry, and an entry is at most queuestore.MaxEntryBytes,
// so one page stays well under the 4 MiB gRPC message limit.
const DeadLetterPageBytes = 2 << 20

// doDeadLetterRead returns the caller's own dead-lettered entries with their
// bodies. It is read-only and uses the same checks as DeadLetters: the caller
// must be a listed consumer, under a live lease of the queue's owner.
func (n *Node) doDeadLetterRead(msg []byte, caller callerauth.Request) (proto.Message, error) {
	var b queuev1.DeadLetterReadRequest
	if err := proto.Unmarshal(msg, &b); err != nil {
		return nil, status.Error(codes.InvalidArgument, err.Error())
	}
	if err := n.admitReader(caller, b.QueueId); err != nil {
		return nil, err
	}
	var pk [32]byte
	copy(pk[:], b.ProducerKey)
	out := &queuev1.DeadLetterReadResponse{}
	size := 0
	for _, seq := range n.cfg.Store.DeadLetters(b.QueueId, pk, caller.Account) {
		if seq <= b.AfterSequence {
			continue
		}
		st, err := n.cfg.Store.Get(b.QueueId, pk, seq)
		if err != nil {
			return nil, status.Error(codes.NotFound, err.Error())
		}
		cost := len(st.Ciphertext) + len(st.Signature)
		if len(out.Entries) > 0 && size+cost > DeadLetterPageBytes {
			out.More = true
			break
		}
		size += cost
		out.NextAfter = seq
		out.Entries = append(out.Entries, &queuev1.ReceiveResponse{
			Sequence:       st.Entry.Sequence,
			Ciphertext:     st.Ciphertext,
			Signature:      st.Signature,
			PayloadHash:    st.Entry.PayloadHash[:],
			PrevEntryHash:  st.Entry.PrevEntryHash[:],
			Group:          st.Entry.Group,
			CiphertextHash: st.Entry.CiphertextHash[:],
			Deadline:       st.Entry.Deadline,
		})
	}
	return out, nil
}

var (
	errNotAReader = errors.New("caller is not a listed consumer of this queue")
	// errNoOwnersLease is one text for every case, so it tells a stranger nothing about the queue.
	errNoOwnersLease = errors.New("the queue is not admitted to this node, or the lease named is not a live lease of the queue's owner on this provider")
)

// queueIDOf reads the queue id of a send, a read, an ack or a dead-letter request.
func queueIDOf(path string, msg []byte) ([]byte, error) {
	var b interface {
		proto.Message
		GetQueueId() []byte
	}
	switch path {
	case PathAppend:
		b = &queuev1.AppendRequest{}
	case PathReceive:
		b = &queuev1.ReceiveRequest{}
	case PathAck:
		b = &queuev1.AckRequest{}
	case PathDeadLetters:
		b = &queuev1.DeadLettersRequest{}
	case PathDeadLetterRead:
		b = &queuev1.DeadLetterReadRequest{}
	default:
		return nil, status.Error(codes.PermissionDenied, "no lease rule for this route")
	}
	if err := proto.Unmarshal(msg, b); err != nil {
		return nil, status.Error(codes.InvalidArgument, err.Error())
	}
	return b.GetQueueId(), nil
}

// ownersLease is the lease rule of a queue (ADR-067 Amendment 3): the lease named must be live on this provider and
// belong to the queue's owner. The queue's lists decide who may send or read under it. The owner comes from the
// installed policy, whose owner never changes for a queue id (queueregistry.Store.Install).
func (n *Node) ownersLease(req callerauth.Request, queueID []byte) error {
	if n.cfg.Admissions == nil {
		return errNoOwnersLease
	}
	a, ok := n.cfg.Admissions.Admitted(queueID)
	if !ok {
		return errNoOwnersLease
	}
	consumer, live, err := n.consumerOf(req, req.LeaseID)
	if err != nil {
		return err
	}
	if !live || consumer != a.Policy.Owner {
		return errNoOwnersLease
	}
	return nil
}

// admitReader is the check of every read, ack and dead-letter operation: the owner's lease, then the current
// admission and its list. The admission is read last, so a slow lease read cannot let an old list through.
func (n *Node) admitReader(caller callerauth.Request, queueID []byte) error {
	if err := n.ownersLease(caller, queueID); err != nil {
		return refusal(err)
	}
	if err := n.admitConsumer(queueID, caller.Account); err != nil {
		return admitError(err)
	}
	return nil
}

func (n *Node) doAck(msg []byte, caller callerauth.Request) (proto.Message, error) {
	var b queuev1.AckRequest
	if err := proto.Unmarshal(msg, &b); err != nil {
		return nil, status.Error(codes.InvalidArgument, err.Error())
	}
	if err := n.admitReader(caller, b.QueueId); err != nil {
		return nil, err
	}
	var pk [32]byte
	copy(pk[:], b.ProducerKey)
	if b.DeadLetter {
		if len(b.EntryHash) != 32 {
			return nil, status.Error(codes.InvalidArgument, "dead-letter needs a 32-byte entry_hash")
		}
		var eh [32]byte
		copy(eh[:], b.EntryHash)
		if err := n.cfg.Store.DeadLetterAck(b.QueueId, pk, caller.Account, b.Sequence, eh); err != nil {
			return nil, status.Error(codes.NotFound, err.Error())
		}
		return &queuev1.AckResponse{Result: "dead-lettered"}, nil
	}
	// QA3b: every ack carries the entry hash, which the node checks against the
	// stored entry. A client that sends none is an older one and is refused
	// clearly, so it cannot be mistaken for a lost acknowledgement.
	if len(b.EntryHash) != 32 {
		return nil, status.Error(codes.InvalidArgument, "this ack needs a 32-byte entry_hash; an older client that sends none is refused, so upgrade tenantctl")
	}
	var eh [32]byte
	copy(eh[:], b.EntryHash)
	if err := n.cfg.Store.AckVerified(b.QueueId, pk, caller.Account, b.Sequence, eh); err != nil {
		return nil, status.Error(codes.NotFound, err.Error())
	}
	return &queuev1.AckResponse{Result: "acked"}, nil
}

func (n *Node) doDeadLetters(msg []byte, caller callerauth.Request) (proto.Message, error) {
	var b queuev1.DeadLettersRequest
	if err := proto.Unmarshal(msg, &b); err != nil {
		return nil, status.Error(codes.InvalidArgument, err.Error())
	}
	if err := n.admitReader(caller, b.QueueId); err != nil {
		return nil, err
	}
	var pk [32]byte
	copy(pk[:], b.ProducerKey)
	return &queuev1.DeadLettersResponse{Sequences: n.cfg.Store.DeadLetters(b.QueueId, pk, caller.Account)}, nil
}

// loopbackListen reports whether addr is a loopback address (plain TCP is allowed there).
func loopbackListen(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}
