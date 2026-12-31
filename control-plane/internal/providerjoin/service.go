package providerjoin

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/openinfra/network/internal/dialtarget"
	"log/slog"
	"math"
	"net"
	"net/url"
	"strconv"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/openinfra/network/internal/blockchainbridge"
	"github.com/openinfra/network/internal/clientaddr"
	"github.com/openinfra/network/internal/compositesig"
	"github.com/openinfra/network/internal/eventlog"
	"github.com/openinfra/network/internal/keyinforce"
	"github.com/openinfra/network/internal/pki"
	controlplanev1 "github.com/openinfra/network/protocol/generated/go/controlplane/v1"
	sharedv1 "github.com/openinfra/network/protocol/generated/go/shared/v1"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"
)

const (
	joinDomain = "openinfra-join-v2\x00"
	// joinVersion is the only join message version accepted (ADR-045 Amendment 9 §3).
	joinVersion uint32 = 2
	// JoinCompositeContext is the ADR-050 composite signature context of the
	// CompleteJoin challenge; the Agent uses the same literal.
	JoinCompositeContext = "openinfra/join/v2"
	// JoinBoundCompositeContext is the context of a composite join signature
	// bound to the TLS session (RFC 9266): it signs the challenge bytes followed
	// by the connection's 32-byte exporter value.
	JoinBoundCompositeContext = "openinfra/join-tls/v2"
	heartbeatDomain           = "openinfra-heartbeat-v1\x00"
	completeTLSKeyDomain      = "openinfra-join-tls-key-v1\x00"
	defaultChallengeTTL       = 2 * time.Minute
	defaultHeartbeatInterval  = 15 * time.Second
	defaultHeartbeatTTL       = 45 * time.Second
	maxHeartbeatClockSkew     = 2 * time.Minute
)

var (
	ErrConflict          = errors.New("idempotency conflict")
	ErrChallengeNotFound = errors.New("challenge not found")
	ErrChallengeExpired  = errors.New("challenge expired")
	ErrChallengeConsumed = errors.New("challenge consumed")
	// ErrCompositeKeyMismatch: the provider already registered a different
	// ADR-050 composite key. Replacing it is a rotation (ADR-049's signed
	// old->new link), never a re-join.
	ErrCompositeKeyMismatch = errors.New("a different composite key is already registered for this provider")
	ErrProviderNotFound     = errors.New("provider not found")
	ErrHeartbeatReplay      = errors.New("heartbeat sequence is not increasing")
	// ErrProviderRevoked: REVOKED is final. No join or chain reconciliation
	// moves a provider out of it (ADR-027 §4).
	ErrProviderRevoked = errors.New("provider is revoked")
	// ErrTooManyNeverActive: MaxNeverActiveProviders providers have joined and never been active. A new
	// provider must then be registered on the chain first; a repeat join is not refused. The Agent matches
	// "own register_provider" in the text: it registers by itself, then retries the join.
	ErrTooManyNeverActive = errors.New("too many providers have joined and not yet become active: a new one needs the provider's own register_provider first; the Agent submits it, then retry")
	// ErrKeyHeldElsewhere: the key is already the key in force of another provider.
	ErrKeyHeldElsewhere = errors.New("public_key is already the key in force of another provider")
	// ErrKeyChangedAtCounter: the stored key in force differs from the chain's at the same counter.
	ErrKeyChangedAtCounter = errors.New("the stored key in force differs from the chain's at this counter")
	// ErrChainReadStale: the finalized read is older than the stored state.
	ErrChainReadStale = errors.New("the finalized chain read is older than the stored key state: retry the join")
	// ErrPendingNeedsComposite: a pending account completes only with its composite key.
	ErrPendingNeedsComposite = errors.New("a pending account must join with its composite_public_key")
)

type Challenge struct {
	ChallengeID     string
	BeginRequestID  string
	RequestHash     [32]byte
	PublicKey       []byte
	ProtocolVersion string
	AgentVersion    string
	AgentEndpoint   string
	Nonce           []byte
	ExpiresAt       time.Time
	// CompositePublicKey is the optional ADR-050 composite Ed25519 +
	// ML-DSA-65 key announced at BeginJoin (nil for a legacy Agent).
	CompositePublicKey []byte
	// Account is the chain account the join is for (ADR-045 Amendment 9 §3). It is nil for a challenge begun before
	// join version 2 existed; CompleteJoin refuses such a challenge.
	Account []byte
	// Rotations is the counter the Agent held for its key at BeginJoin (only the chain sets it; the Agent reads it).
	Rotations uint64
	// JoinVersion is the join message version the challenge was begun with. Only version 2 is accepted.
	JoinVersion uint32
}

type Completion struct {
	RequestID    string
	RequestHash  [32]byte
	Challenge    Challenge
	ProviderID   string
	Capabilities []byte
	RegisteredAt time.Time
	Status       sharedv1.NodeStatus
	// ChainBlock and ChainRotations are the finalized head CompleteJoin read, stored with the key in force.
	ChainBlock     uint64
	ChainRotations uint64
	// ChainRegistered: that head shows the account registered as a provider. Such a provider joins even when the
	// places for providers that were never active are all taken.
	ChainRegistered bool
}

type ChainFinalization struct {
	ExtrinsicHash        []byte
	FinalizedBlockHash   []byte
	FinalizedBlockNumber uint64
}

type ProviderIdentity struct {
	// Account is the provider's account: its id is derived from it, and it never changes.
	Account []byte
	// PublicKey is the key in force (ADR-045 Amendment 9 §1): the only key a signature of this provider is
	// checked against.
	PublicKey []byte
	// CompositePublicKey is the registered ADR-050 composite key, nil for a
	// provider that has not upgraded yet.
	CompositePublicKey []byte
	Status             sharedv1.NodeStatus
}

// ErrKeyNotInForce and ErrKeyReadStale are the shared refusals of keyinforce.CheckInForce.
var (
	ErrKeyNotInForce = keyinforce.ErrNotInForce
	ErrKeyReadStale  = keyinforce.ErrReadStale
)

// KeyRefresher makes one read of the chain for an account, at most once per limit. A signature by a key the
// Control Plane does not hold causes that read before the refusal (ADR-045 Amendment 9 §1). It reports whether a
// read was made.
type KeyRefresher interface {
	Refresh(ctx context.Context, account [32]byte) (bool, error)
}

type Repository interface {
	CreateOrGetChallenge(context.Context, Challenge) (Challenge, error)
	// PruneExpiredChallenges deletes the unconsumed challenges that expired before now.
	PruneExpiredChallenges(ctx context.Context, now time.Time) error
	// EvictOldestChallenges deletes the n oldest unconsumed, unexpired challenges. It is the
	// fallback when this process does not know which caller holds the open challenges.
	EvictOldestChallenges(ctx context.Context, now time.Time, n int) error
	// DeleteChallenge removes one challenge.
	DeleteChallenge(ctx context.Context, challengeID string) (bool, error)
	// CountPendingChallenges counts the unconsumed, unexpired challenges: all of them,
	// and those for publicKey.
	CountPendingChallenges(ctx context.Context, publicKey []byte, now time.Time) (total, forKey int, err error)
	// ChallengeByBeginRequest returns the challenge an earlier BeginJoin with this request id
	// stored, if there is one, whatever its state.
	ChallengeByBeginRequest(ctx context.Context, requestID string) (Challenge, bool, error)
	GetChallenge(context.Context, string) (Challenge, error)
	// ChargeChainRead counts one chain read against a challenge. It reports false, and counts nothing, once max
	// reads are used.
	ChargeChainRead(ctx context.Context, challengeID string, max int) (bool, error)
	// RecordCertificate stores a serial the Control Plane issued to providerID with the counter the issuing join proved.
	RecordCertificate(ctx context.Context, serial, providerID string, rotations uint64, expiresAt time.Time) error
	// CertificateRecord returns the provider and counter a serial was issued with, and whether it is on record.
	CertificateRecord(ctx context.Context, serial string) (providerID string, rotations uint64, found bool, err error)
	// ProviderRotations returns the provider's stored counter, failing when its stored key state is not in force.
	ProviderRotations(ctx context.Context, providerID string) (uint64, error)
	// RenewCertificateRecord stores newSerial with the counter of currentSerial, in one transaction that locks the provider's
	// row and refuses unless that counter equals the provider's present counter.
	RenewCertificateRecord(ctx context.Context, providerID, currentSerial, newSerial string, expiresAt time.Time) error
	// HighestKeyBlock returns the highest block at which a stored provider's key was read, or 0 when none is stored.
	HighestKeyBlock(context.Context) (uint64, error)
	// CompleteJoin and ActivateProvider return ErrProviderRevoked, and change
	// nothing, for a revoked provider.
	CompleteJoin(context.Context, Completion) (Completion, error)
	ActivateProvider(context.Context, string, ChainFinalization) (Completion, error)
	ProviderIdentity(context.Context, string) (ProviderIdentity, error)
	// JoinRecord reads the stored provider row, with no chain read: the cheap early check of BeginJoin.
	JoinRecord(context.Context, string) (JoinRecord, error)
}

// JoinRecord is what the stored provider row says before any chain read. Found is false for an account that never joined.
// Rotations is the counter the Control Plane stored from a finalized read, so a request below it is from an old state.
type JoinRecord struct {
	Found              bool
	PublicKey          []byte
	Rotations          uint64
	Pending            bool
	CompositePublicKey []byte
	Status             sharedv1.NodeStatus
}

type ProviderRegistrar interface {
	EnsureActive(context.Context, [ed25519.PublicKeySize]byte) ([]byte, []byte, uint64, error)
}

type HeartbeatStore interface {
	Accept(context.Context, string, string, uint64, [32]byte, []byte, time.Duration) error
}

type WorkloadService interface {
	SubmitWorkload(context.Context, *controlplanev1.SubmitWorkloadRequest) (*controlplanev1.SubmitWorkloadResponse, error)
	GetWorkload(context.Context, *controlplanev1.GetWorkloadRequest) (*controlplanev1.GetWorkloadResponse, error)
	StopWorkload(context.Context, *controlplanev1.StopWorkloadRequest) (*controlplanev1.StopWorkloadResponse, error)
}

// WorkloadReconciler reconciles this heartbeat's Agent-reported
// workload_status against the Control Plane's own authoritative workload
// state (ADR-028 §4). Optional, like ValidatorSource/BandwidthUsageStore:
// SetWorkloadReconciler may be left unset, and a reconciliation failure
// degrades to a warning log inside ReportHeartbeat rather than failing the
// whole heartbeat -- liveness (this RPC's core job) must not depend on
// reconciliation succeeding, the same fail-open posture every other
// optional heartbeat side-effect in this file already uses.
type WorkloadReconciler interface {
	ReconcileWorkloadStatus(ctx context.Context, providerID string, statuses []*controlplanev1.WorkloadStatusSummary) error
}

// ValidatorSource reads the current active Network Validator set (raw
// 32-byte Ed25519 public keys) so ReportHeartbeat can push it to the Agent
// every ~15s (ADR-013 §3). Optional, like orchestrator's ReputationSource:
// SetValidatorSource may be left unset, and a read failure once set must
// degrade to an empty allowlist rather than fail the heartbeat -- liveness
// must never depend on the chain being reachable.
type ValidatorSource interface {
	LatestActiveValidatorKeys(ctx context.Context) ([][32]byte, error)
}

// EventExporter is SubscribeEvents' (ADR-039 §10, issue #33) read
// dependency: eventlog.PostgresRepository's ExportSubject implements this
// directly. Optional, like ValidatorSource/WorkloadReconciler:
// SetEventExporter may be left unset, in which case SubscribeEvents fails
// loudly with Unavailable (matching SubmitWorkload/GetWorkload/
// StopWorkload's own nil-guard convention just below) rather than
// silently streaming nothing -- a witness getting an explicit "not
// configured" error is very different from a witness that believes it
// received a subject's complete (empty) history.
type EventExporter interface {
	ExportSubject(ctx context.Context, subjectType eventlog.SubjectType, subjectID []byte, sinceSequence uint64, limit int) ([]eventlog.Entry, error)
}

type Service struct {
	controlplanev1.UnimplementedControlPlaneServiceServer
	// trustedProxies decides which caller address a per-source limit counts (see clientaddr).
	trustedProxies clientaddr.Trusted
	// allowInternalEndpoints lets an agent_endpoint name a private or loopback address. Off in
	// production; only the dev stack turns it on.
	allowInternalEndpoints bool
	// sourceMu guards openBySource: expiry times of the open challenges each source started.
	// It is per process, so each Control Plane counts its own callers.
	sourceMu           sync.Mutex
	openBySource       map[string][]openEntry
	lastSourceSweep    time.Time
	repository         Repository
	heartbeats         HeartbeatStore
	registrar          ProviderRegistrar
	now                func() time.Time
	challengeTTL       time.Duration
	heartbeatInterval  time.Duration
	workloads          WorkloadService
	validators         ValidatorSource
	bandwidthUsage     BandwidthUsageStore
	workloadReconciler WorkloadReconciler
	ca                 *pki.CA
	// leafTTL is the lifetime of the certificates ca issues; zero is pki.DefaultLeafTTL.
	leafTTL time.Duration
	// channelBinding returns the RFC 9266 exporter value of the connection a
	// request arrived on. pki.ChannelBinding in production; tests inject one.
	channelBinding func(context.Context) ([]byte, error)
	renewalNonces  RenewalNonceStore
	eventExporter  EventExporter
	providerEvents ProviderEventSink
	providerHeads  ProviderHeadSource
	keyRefresher   KeyRefresher
	chainGenesis   [32]byte
	joinChain      JoinChain
	joinReadsOnce  sync.Once
	joinReads      *keyinforce.Limiter
}

// SetKeyRefresher lets a signature by a key the Control Plane does not hold cause one chain read before it is
// refused. Nil leaves the refusal immediate.
func (s *Service) SetKeyRefresher(refresher KeyRefresher) { s.keyRefresher = refresher }

// identityWithRefresh returns the provider's identity and whether verify accepts it under the key in force. When
// verify refuses the key in force, the Control Plane reads the chain once more for this provider (rate-limited by
// the refresher), then checks again. A signature by a key it does not hold is refused after that read.
func (s *Service) identityWithRefresh(ctx context.Context, providerID string, verify func(publicKey []byte) bool) (ProviderIdentity, bool, error) {
	identity, err := s.repository.ProviderIdentity(ctx, providerID)
	if err != nil {
		return ProviderIdentity{}, false, err
	}
	if verify(identity.PublicKey) {
		return identity, true, nil
	}
	// Only an ACTIVE provider causes a chain read: a provider that is not active is refused without one.
	if s.keyRefresher == nil || len(identity.Account) != 32 || identity.Status != sharedv1.NodeStatus_NODE_STATUS_ACTIVE {
		return identity, false, nil
	}
	var account [32]byte
	copy(account[:], identity.Account)
	// The stored identity is read again whenever the refresher gave no error, even when it stored no new read (a waiter
	// that shared one, or a read too soon): the stored state is the answer.
	if _, err := s.keyRefresher.Refresh(ctx, account); err != nil {
		return identity, false, nil
	}
	identity, err = s.repository.ProviderIdentity(ctx, providerID)
	if err != nil {
		return ProviderIdentity{}, false, err
	}
	return identity, verify(identity.PublicKey), nil
}

func (s *Service) SetWorkloadService(workloads WorkloadService) { s.workloads = workloads }

// SetValidatorSource enables pushing the active Network Validator allowlist
// on every heartbeat response. See ValidatorSource's doc comment for the
// degraded-mode behavior when unset or when a read fails.
func (s *Service) SetValidatorSource(validators ValidatorSource) { s.validators = validators }

// SetWorkloadReconciler enables ADR-028 §4 status-first reconciliation on
// every heartbeat. See WorkloadReconciler's doc comment for the
// degraded-mode behavior when unset or when reconciliation fails.
func (s *Service) SetWorkloadReconciler(reconciler WorkloadReconciler) {
	s.workloadReconciler = reconciler
}

// SetCertificateAuthority enables ADR-027 mTLS PKI enrollment
// (CompleteJoin) and renewal (RenewCertificate). Left unset, CompleteJoin
// silently skips issuance for a caller that doesn't set tls_public_key
// (legacy Agents on the pre-ADR-027 static-cert path keep working
// unaffected, matching the ADR §6 migration sequencing), and both
// RenewCertificate and a CompleteJoin that DOES set tls_public_key fail
// loudly with Unavailable rather than silently omitting a certificate the
// caller explicitly asked for.
func (s *Service) SetCertificateAuthority(ca *pki.CA) { s.ca = ca }

// SetCertificateLifetime changes how long an issued certificate is valid. Zero keeps pki.DefaultLeafTTL.
func (s *Service) SetCertificateLifetime(ttl time.Duration) { s.leafTTL = ttl }

func (s *Service) certificateLifetime() time.Duration {
	if s.leafTTL == 0 {
		return pki.DefaultLeafTTL
	}
	return s.leafTTL
}

// SetRenewalNonceStore enables RenewCertificate's replay protection (the
// nonce half of ADR-027 §3's timestamp+nonce shape, mirroring
// ReportHeartbeat's sequence check). Required whenever a CA is configured;
// RenewCertificate returns Unavailable without it rather than accepting a
// renewal with no replay protection at all.
func (s *Service) SetRenewalNonceStore(store RenewalNonceStore) { s.renewalNonces = store }

// SetEventExporter enables SubscribeEvents (ADR-039 §10). See
// EventExporter's own doc comment for the fail-loud behavior when unset.
func (s *Service) SetEventExporter(exporter EventExporter) { s.eventExporter = exporter }

func (s *Service) SubmitWorkload(ctx context.Context, request *controlplanev1.SubmitWorkloadRequest) (*controlplanev1.SubmitWorkloadResponse, error) {
	if s.workloads == nil {
		return nil, status.Error(codes.Unavailable, "workload service is unavailable")
	}
	return s.workloads.SubmitWorkload(ctx, request)
}

func (s *Service) GetWorkload(ctx context.Context, request *controlplanev1.GetWorkloadRequest) (*controlplanev1.GetWorkloadResponse, error) {
	if s.workloads == nil {
		return nil, status.Error(codes.Unavailable, "workload service is unavailable")
	}
	return s.workloads.GetWorkload(ctx, request)
}

func (s *Service) StopWorkload(ctx context.Context, request *controlplanev1.StopWorkloadRequest) (*controlplanev1.StopWorkloadResponse, error) {
	if s.workloads == nil {
		return nil, status.Error(codes.Unavailable, "workload service is unavailable")
	}
	return s.workloads.StopWorkload(ctx, request)
}

func NewService(repository Repository, heartbeats HeartbeatStore, registrar ProviderRegistrar) *Service {
	return &Service{
		repository:        repository,
		heartbeats:        heartbeats,
		registrar:         registrar,
		now:               time.Now,
		challengeTTL:      defaultChallengeTTL,
		heartbeatInterval: defaultHeartbeatInterval,
		channelBinding:    pki.ChannelBinding,
	}
}

// maxPendingChallengesPerSource caps the open challenges one caller address may hold. An IPv6
// caller is counted by its /64, so one host cannot multiply it.
const maxPendingChallengesPerSource = 16

// openEntry is one open challenge a caller address started: its id and when it expires.
type openEntry struct {
	challengeID string
	expiry      time.Time
	// stored is set once the challenge is in the table. A reservation that is not stored yet is
	// never a victim: its delete would find nothing, and the begin would then be stored untracked (JN6).
	stored bool
}

// SetTrustedProxies sets the proxies whose X-Forwarded-For lines name the caller (see clientaddr).
func (s *Service) SetTrustedProxies(trusted clientaddr.Trusted) { s.trustedProxies = trusted }

// SetAllowInternalAgentEndpoints lets agent endpoints name private or loopback addresses.
// Leave it off outside the dev stack.
func (s *Service) SetAllowInternalAgentEndpoints(allowed bool) { s.allowInternalEndpoints = allowed }

// Caps on the join challenges that are still open. A legitimate join needs one
// challenge at a time, so these are far above normal use.
const maxPendingChallenges = 1024

// maxChainReadsPerChallenge caps the chain reads one challenge may cause.
const maxChainReadsPerChallenge = 3

// MaxNeverActiveProviders bounds the providers that have joined and never become active, so joins cannot
// fill the providers table. A provider that has been active once is not counted. Keys cost nothing, so anyone can
// take every place: a provider already registered on the chain, which costs a fee, joins whatever the count.
const MaxNeverActiveProviders = 256

func (s *Service) BeginJoin(ctx context.Context, request *controlplanev1.BeginJoinRequest) (*controlplanev1.BeginJoinResponse, error) {
	if request != nil && request.JoinVersion != joinVersion {
		// An old Agent is told to update before any other field is checked, as a refusal of its version.
		return nil, status.Error(codes.FailedPrecondition, fmt.Sprintf("update the Agent to join version %d", joinVersion))
	}
	if err := validateBeginJoin(request, s.allowInternalEndpoints); err != nil {
		return nil, status.Error(codes.InvalidArgument, err.Error())
	}
	// BeginJoin is not signed, so it makes no chain read (ADR-045 Amendment 9 §3): it refuses only what the stored state shows.
	if err := s.checkStoredJoin(ctx, request); err != nil {
		return nil, err
	}

	nonce := make([]byte, 32)
	if _, err := rand.Read(nonce); err != nil {
		return nil, status.Error(codes.Internal, "challenge generation failed")
	}
	// Challenges that expired unused are removed first, so the caps below count only live ones.
	// Each challenge a caller starts is stored until it expires: without these caps, one caller
	// (or a few keys) could fill the table with challenges nobody completes.
	now := s.now().UTC()
	// A repeat of a request that already has a challenge gets that challenge back, even when the
	// caps are full: it adds nothing to the open set.
	_, replay, err := s.repository.ChallengeByBeginRequest(ctx, request.RequestId)
	if err != nil {
		return nil, repositoryError(err)
	}
	source := s.sourceKey(ctx)
	// The id is chosen before anything else, so the caller's slot can name it while it is reserved.
	challengeID := uuid.NewString()
	if !replay {
		if err := s.repository.PruneExpiredChallenges(ctx, now); err != nil {
			return nil, repositoryError(err)
		}
		// The caller's slot is taken under the same lock that checks the room, before anything
		// is stored, so parallel begins from one address cannot all pass the check.
		if !s.reserveSource(source, challengeID, now.Add(s.challengeTTL), now) {
			return nil, status.Error(codes.ResourceExhausted, "too many pending join challenges from this address, retry after they expire")
		}
		// A full table makes room by evicting the open challenges of the caller that holds the
		// most, the oldest of those first, so a flood cannot push out a provider that has one open
		// challenge. A real provider's begin therefore always succeeds. The newcomer's own
		// reservation is never the victim.
		total, _, err := s.repository.CountPendingChallenges(ctx, request.PublicKey, now)
		if err != nil {
			s.releaseSource(source, challengeID, now)
			return nil, repositoryError(err)
		}
		if excess := total - maxPendingChallenges + 1; excess > 0 {
			if err := s.evictForNewcomer(ctx, now, excess, challengeID); err != nil {
				s.releaseSource(source, challengeID, now)
				return nil, repositoryError(err)
			}
		}
	}
	challenge := Challenge{
		ChallengeID:     challengeID,
		BeginRequestID:  request.RequestId,
		RequestHash:     beginRequestHash(request),
		PublicKey:       bytes.Clone(request.PublicKey),
		ProtocolVersion: request.ProtocolVersion,
		AgentVersion:    request.AgentVersion,
		AgentEndpoint:   request.AgentEndpoint,
		Nonce:           nonce,
		ExpiresAt:       now.Add(s.challengeTTL),

		CompositePublicKey: bytes.Clone(request.CompositePublicKey),
		Account:            bytes.Clone(request.Account),
		Rotations:          request.Rotations,
		JoinVersion:        request.JoinVersion,
	}
	stored, err := s.repository.CreateOrGetChallenge(ctx, challenge)
	if err != nil {
		if !replay {
			s.releaseSource(source, challengeID, now)
		}
		return nil, repositoryError(err)
	}
	if !replay {
		if stored.ChallengeID != challengeID {
			// The stored challenge is not new: give back the slot reserved for it.
			s.releaseSource(source, challengeID, now)
		} else {
			s.markStored(source, challengeID)
		}
	}
	return &controlplanev1.BeginJoinResponse{
		ChallengeId:    stored.ChallengeID,
		ChallengeNonce: bytes.Clone(stored.Nonce),
		ExpiresAt:      timestamppb.New(stored.ExpiresAt),
		// Advertised only when this very connection has a TLS 1.3 exporter,
		// i.e. when CompleteJoin could verify a bound signature on it.
		TlsChannelBindingSupported: s.hasChannelBinding(ctx),
		// An Agent that reads no chain signs its join for this genesis (formats §3).
		ChainGenesis: bytes.Clone(s.chainGenesis[:]),
	}, nil
}

// checkStoredJoin refuses a BeginJoin that the stored provider row already shows to be wrong. It reads no chain: whatever
// the chain would add can only decide at CompleteJoin, where the signature and the finalized read are checked.
func (s *Service) checkStoredJoin(ctx context.Context, request *controlplanev1.BeginJoinRequest) error {
	providerDigest := sha256.Sum256(request.Account)
	record, err := s.repository.JoinRecord(ctx, hex.EncodeToString(providerDigest[:]))
	if err != nil {
		return repositoryError(err)
	}
	if !record.Found {
		return nil
	}
	switch {
	case record.Status == sharedv1.NodeStatus_NODE_STATUS_REVOKED:
		return repositoryError(ErrProviderRevoked)
	case record.Pending && len(request.CompositePublicKey) == 0:
		return status.Error(codes.FailedPrecondition, "a pending account must join with its composite_public_key: a join without one is refused")
	// At the counter already stored, a registered composite key is final. A higher counter is a rotation that the chain
	// has not been stored for yet: the transaction decides it, with the pending rules.
	case !record.Pending && request.Rotations == record.Rotations && len(record.CompositePublicKey) > 0 &&
		len(request.CompositePublicKey) > 0 && !bytes.Equal(record.CompositePublicKey, request.CompositePublicKey):
		return status.Error(codes.FailedPrecondition, "the composite key is already registered: a join does not replace it")
	case request.Rotations < record.Rotations:
		return status.Error(codes.FailedPrecondition, "the Agent's key counter is older than the one the Control Plane stored: the Agent must read its counter from the chain again")
	}
	return nil
}

// sourceKey is the caller address a per-source limit counts, read through the trusted-proxy
// rule. Empty when the call has no peer (in-process calls), which the per-source limit skips.
func (s *Service) sourceKey(ctx context.Context) string {
	p, ok := peer.FromContext(ctx)
	if !ok || p.Addr == nil {
		return ""
	}
	var forwarded []string
	if md, ok := metadata.FromIncomingContext(ctx); ok {
		forwarded = md.Get("x-forwarded-for")
	}
	ip := s.trustedProxies.IPFor(p.Addr.String(), forwarded)
	return s.trustedProxies.KeyFor(ip)
}

// reserveSource takes one open-challenge slot for source at now, if it has room, and records
// challengeID in it until expiry, in the same step under sourceMu. An empty source is not limited.
// Expired entries are dropped first, and every source is swept at most once a minute, so a source
// that never comes back does not stay in memory. A slot that is not used is given back with
// releaseSource.
func (s *Service) reserveSource(source, challengeID string, expiry, now time.Time) bool {
	if source == "" {
		return true
	}
	s.sourceMu.Lock()
	defer s.sourceMu.Unlock()
	if s.openBySource == nil {
		s.openBySource = make(map[string][]openEntry)
	}
	if now.Sub(s.lastSourceSweep) >= time.Minute {
		for key := range s.openBySource {
			s.pruneSourceLocked(key, now)
		}
		s.lastSourceSweep = now
	}
	open := s.pruneSourceLocked(source, now)
	if len(open) >= maxPendingChallengesPerSource {
		return false
	}
	s.openBySource[source] = append(s.openBySource[source], openEntry{challengeID: challengeID, expiry: expiry})
	return true
}

// markStored marks the reservation of challengeID as stored, so it may now be evicted.
func (s *Service) markStored(source, challengeID string) {
	if source == "" {
		return
	}
	s.sourceMu.Lock()
	defer s.sourceMu.Unlock()
	open := s.openBySource[source]
	for i := range open {
		if open[i].challengeID == challengeID {
			open[i].stored = true
			return
		}
	}
}

// releaseSource drops the entry for challengeID from source, for a challenge that was not stored
// as new. An empty challengeID (the reservation was never recorded) changes nothing.
func (s *Service) releaseSource(source, challengeID string, _ time.Time) {
	if source == "" || challengeID == "" {
		return
	}
	s.sourceMu.Lock()
	defer s.sourceMu.Unlock()
	s.removeEntryLocked(source, challengeID)
}

// removeEntryLocked drops one open entry of source; the caller holds sourceMu.
func (s *Service) removeEntryLocked(source, challengeID string) {
	open := s.openBySource[source]
	for i, e := range open {
		if e.challengeID == challengeID {
			open = append(open[:i], open[i+1:]...)
			break
		}
	}
	if len(open) == 0 {
		delete(s.openBySource, source)
	} else {
		s.openBySource[source] = open
	}
}

// pruneSourceLocked drops the expired entries of source; the caller holds sourceMu.
func (s *Service) pruneSourceLocked(source string, now time.Time) []openEntry {
	open := s.openBySource[source][:0]
	for _, e := range s.openBySource[source] {
		if e.expiry.After(now) {
			open = append(open, e)
		}
	}
	if len(open) == 0 {
		delete(s.openBySource, source)
		return nil
	}
	s.openBySource[source] = open
	return open
}

// evictForNewcomer deletes excess open challenges to make room: first from the caller address
// that holds the most of them, its oldest first. When this process does not track any, the oldest
// open challenges of the table go instead.
//
// A tracked challenge that is already gone from the table (consumed by a completed join, or
// swept as expired) frees no room: it is dropped from tracking and another victim is chosen.
func (s *Service) evictForNewcomer(ctx context.Context, now time.Time, excess int, newcomerID string) error {
	for excess > 0 {
		victimSource, victimID := s.pickVictim(now, newcomerID)
		if victimID == "" {
			if err := s.repository.EvictOldestChallenges(ctx, now, 1); err != nil {
				return err
			}
			excess--
			continue
		}
		deleted, err := s.repository.DeleteChallenge(ctx, victimID)
		if err != nil {
			return err
		}
		s.sourceMu.Lock()
		s.removeEntryLocked(victimSource, victimID)
		s.sourceMu.Unlock()
		if deleted {
			excess--
		}
	}
	return nil
}

// pickVictim returns the oldest open challenge of the address that holds the most, or nothing.
// The newcomer's own reservation (skipID) is never chosen.
func (s *Service) pickVictim(now time.Time, skipID string) (string, string) {
	s.sourceMu.Lock()
	defer s.sourceMu.Unlock()
	var bestSource, bestID string
	bestCount := 0
	var bestExpiry time.Time
	for source := range s.openBySource {
		open := s.pruneSourceLocked(source, now)
		others := open[:0:0]
		for _, e := range open {
			if e.challengeID != skipID && e.stored {
				others = append(others, e)
			}
		}
		open = others
		if len(open) == 0 {
			continue
		}
		oldest := open[0]
		for _, e := range open[1:] {
			if e.expiry.Before(oldest.expiry) {
				oldest = e
			}
		}
		switch {
		case len(open) > bestCount,
			len(open) == bestCount && oldest.expiry.Before(bestExpiry):
			bestSource, bestID, bestCount, bestExpiry = source, oldest.challengeID, len(open), oldest.expiry
		}
	}
	return bestSource, bestID
}

// hasChannelBinding reports whether the connection ctx arrived on can supply an
// RFC 9266 exporter value.
func (s *Service) hasChannelBinding(ctx context.Context) bool {
	if s.channelBinding == nil {
		return false
	}
	_, err := s.channelBinding(ctx)
	return err == nil
}

// WaitingForValidatorVerificationMessage is CompleteJoin's FailedPrecondition
// message while a registered provider waits for the validators to verify it
// through a governance proposal (ADR-049 Amendment 3). Exported so the Agent's
// message coupling is pinned by a test on both sides of the wire.
const WaitingForValidatorVerificationMessage = "provider verification requires the validators' approval (ADR-049 Amendment 3): the validators must verify this provider through a governance proposal, then retry the join"

func (s *Service) CompleteJoin(ctx context.Context, request *controlplanev1.CompleteJoinRequest) (*controlplanev1.CompleteJoinResponse, error) {
	if err := validateCompleteJoin(request); err != nil {
		return nil, status.Error(codes.InvalidArgument, err.Error())
	}
	challenge, err := s.repository.GetChallenge(ctx, request.ChallengeId)
	if err != nil {
		return nil, repositoryError(err)
	}
	if s.chainGenesis == ([32]byte{}) {
		return nil, status.Error(codes.Unavailable, "the chain genesis is not configured: joins are not accepted")
	}
	if challenge.JoinVersion != joinVersion || len(challenge.Account) != ed25519.PublicKeySize || len(challenge.Nonce) != 32 {
		return nil, status.Error(codes.FailedPrecondition, "the challenge was begun without join version 2: update the Agent to join version 2")
	}
	// Every join sends its TLS key: a join without one is refused. The signed bytes are the same for a key and for the
	// zeros of the old placeholder, so no signature changes with this rule.
	if len(request.TlsPublicKey) != 32 {
		return nil, status.Error(codes.InvalidArgument, "tls_public_key must be 32 bytes: every join sends its TLS key")
	}
	if len(request.TlsPublicKey) == 32 && bytes.Equal(request.TlsPublicKey, make([]byte, 32)) {
		// 32 zero bytes sign the same message as "no TLS key", and that key is a point of small order.
		return nil, status.Error(codes.InvalidArgument, "tls_public_key must not be all zeros")
	}
	// The signed message names the chain, the account, the key, the counter, the composite key, the TLS key and the
	// endpoint (formats §3), so the signature cannot be moved to another network, account or key.
	signed := JoinMessage(s.chainGenesis, challenge, request.TlsPublicKey)
	if !ed25519.Verify(ed25519.PublicKey(challenge.PublicKey), signed, request.ChallengeSignature) {
		return nil, status.Error(codes.Unauthenticated, "invalid challenge signature")
	}
	// ADR-050 stage 1, dual-accept: an Agent that announced a composite key
	// at BeginJoin must also prove it holds BOTH halves, over the same bytes
	// as the legacy signature. A legacy Agent (no composite key) is accepted
	// exactly as before until ADR-050 stage 4.
	switch {
	case len(challenge.CompositePublicKey) > 0:
		if len(request.CompositeSignature) == 0 {
			return nil, status.Error(codes.InvalidArgument, "composite_signature is required: BeginJoin announced a composite_public_key")
		}
		compositeContext, compositeMessage := JoinCompositeContext, signed
		if request.TlsChannelBinding {
			// ADR-050 stage 1, RFC 9266: the signature also covers this
			// connection's exporter value, computed here from our own side
			// of the TLS session. A signature made on another session fails.
			var exporter []byte
			err := pki.ErrNoChannelBinding
			if s.channelBinding != nil {
				exporter, err = s.channelBinding(ctx)
			}
			if err != nil {
				return nil, status.Error(codes.FailedPrecondition, "tls_channel_binding requested but this connection has no TLS 1.3 channel binding")
			}
			compositeContext, compositeMessage = JoinBoundCompositeContext, append(bytes.Clone(signed), exporter...)
		}
		if err := compositesig.Verify(challenge.CompositePublicKey, compositeContext, compositeMessage, request.CompositeSignature); err != nil {
			return nil, status.Error(codes.Unauthenticated, "invalid composite challenge signature")
		}
	case request.TlsChannelBinding:
		return nil, status.Error(codes.InvalidArgument, "tls_channel_binding requires a composite_public_key at BeginJoin")
	case len(request.CompositeSignature) > 0:
		return nil, status.Error(codes.InvalidArgument, "composite_signature without a composite_public_key at BeginJoin")
	}
	// Both signatures verified: one read of the finalized chain, then the chain's rules (ADR-045 Amendment 9 §3). The
	// read comes before the stored answer of a retried join, so a key replaced within the challenge's life is refused.
	// A challenge pays for a bounded number of chain reads, so a signed challenge cannot be used to load the chain.
	withinLimit, err := s.repository.ChargeChainRead(ctx, challenge.ChallengeID, maxChainReadsPerChallenge)
	if err != nil {
		return nil, repositoryError(err)
	}
	if !withinLimit {
		return nil, status.Error(codes.ResourceExhausted, "this challenge has used its chain reads: begin the join again")
	}
	// The stored highest block is read before the chain, so a key read the 30 s pass stores in between cannot make an
	// honest head look stale.
	highest, err := s.repository.HighestKeyBlock(ctx)
	if err != nil {
		return nil, repositoryError(err)
	}
	state, err := s.readJoinChain(ctx, challenge.Account, challenge.PublicKey)
	if err != nil {
		return nil, err
	}
	// A head older than a key read already stored for any provider is stale, so it is refused before the rules.
	if state.Block < highest {
		return nil, status.Error(codes.Unavailable, "the chain head is older than a key read already stored: retry the join")
	}
	if err := checkChainJoin(state, challenge.Account, challenge.PublicKey, challenge.Rotations); err != nil {
		// A definite refusal by the chain's rules uses the challenge up, so it cannot be tried again.
		if _, deleteErr := s.repository.DeleteChallenge(ctx, challenge.ChallengeID); deleteErr != nil {
			return nil, repositoryError(deleteErr)
		}
		return nil, err
	}
	capabilities, err := proto.Marshal(request.Capabilities)
	if err != nil {
		return nil, status.Error(codes.InvalidArgument, "invalid capabilities")
	}
	now := s.now().UTC()
	// The provider is identified by its account (ADR-045 Amendment 9 §1): provider_id = sha256(account).
	providerDigest := sha256.Sum256(challenge.Account)
	completed, err := s.repository.CompleteJoin(ctx, Completion{
		RequestID:      request.RequestId,
		RequestHash:    completeRequestHash(request, capabilities),
		Challenge:      challenge,
		ProviderID:     hex.EncodeToString(providerDigest[:]),
		Capabilities:   capabilities,
		RegisteredAt:   now,
		Status:         sharedv1.NodeStatus_NODE_STATUS_PENDING,
		ChainBlock:     state.Block,
		ChainRotations: challenge.Rotations,

		ChainRegistered: state.Registered,
	})
	if err != nil {
		return nil, repositoryError(err)
	}
	if completed.Status != sharedv1.NodeStatus_NODE_STATUS_ACTIVE {
		if s.registrar == nil {
			return nil, status.Error(codes.Unavailable, "blockchain registrar is unavailable")
		}
		// The chain knows the provider by its account, not by the key in force, so the registration names the account.
		var identity [ed25519.PublicKeySize]byte
		copy(identity[:], challenge.Account)
		// Logged before the attempt, not only after a failure: every join
		// attempt must leave a trace. The dev-stack bug this replaces made
		// retries after the first failure completely invisible (no log, no
		// state change) because they blocked on the registrar mutex -- the
		// attempt-start line plus the outbox row's state is what makes a
		// retry loop diagnosable.
		slog.Info("provider blockchain registration started", "provider_id", completed.ProviderID)
		extrinsicHash, blockHash, blockNumber, registerErr := s.registrar.EnsureActive(ctx, identity)
		if registerErr != nil {
			slog.Error("provider blockchain registration failed", "provider_id", completed.ProviderID, "error", registerErr)
			if errors.Is(registerErr, blockchainbridge.ErrActivationBondRequired) {
				// ADR-036 §1: activation is gated on a bond the provider
				// places with its OWN key -- the Control Plane cannot and
				// must not place it for them. FailedPrecondition (not
				// Unavailable) so the Agent/operator sees a missing
				// prerequisite, distinct from "the chain is unreachable".
				return nil, status.Error(codes.FailedPrecondition,
					"provider activation requires a self-service on-chain bond (ADR-036); registration is recorded, bond the provider then retry")
			}
			if errors.Is(registerErr, blockchainbridge.ErrRegistrationSelfService) {
				// ADR-049 stage D (issue #337): the Control Plane no longer
				// registers a provider on its behalf. The Agent submits its
				// own register_provider; the join retry then finds it.
				return nil, status.Error(codes.FailedPrecondition,
					"provider registration requires the provider's own register_provider (ADR-049); the Agent submits it, then retry")
			}
			if errors.Is(registerErr, blockchainbridge.ErrActivationSelfService) {
				// ADR-049 stage C: the Verified -> Active edge is the
				// provider's own activate() -- the Control Plane never
				// submits it. The Agent submits it after its bond; the
				// join retry then sees the provider Active on chain.
				return nil, status.Error(codes.FailedPrecondition,
					"provider activation requires the provider's own activate (ADR-049); the Agent submits it, then retry")
			}
			if errors.Is(registerErr, blockchainbridge.ErrVerificationGoverned) {
				// ADR-049 Amendment 3 (issue #337): Registered -> Verified is a
				// governance act. The Control Plane signs no Sudo call and cannot
				// verify the provider; the validators must, through a proposal.
				// A waiting state (FailedPrecondition, like the other
				// self-service waits), not a chain failure. The wording avoids
				// "bond", "own activate" and "own register_provider": the Agent
				// matches those substrings to pick its next step.
				return nil, status.Error(codes.FailedPrecondition,
					WaitingForValidatorVerificationMessage)
			}
			return nil, status.Error(codes.Unavailable, "provider registration is not finalized")
		}
		completed, err = s.repository.ActivateProvider(ctx, completed.ProviderID, ChainFinalization{
			ExtrinsicHash: extrinsicHash, FinalizedBlockHash: blockHash, FinalizedBlockNumber: blockNumber,
		})
		if err != nil {
			return nil, repositoryError(err)
		}
		// The join does NOT fund the provider's account: ADR-044
		// Amendment 1 rule 5 (owner decision 2026-12-09, option 1) -- "No
		// Control Plane code path ever transfers funds to a provider".
		// The ADR-046 §2 operational float comes from the explicit dev
		// funding script (deployments/scripts/fund-dev-providers.sh) in
		// dev/E2E, and from the operator in production; the Agent's own
		// below-threshold degraded report (agent-cli's float monitor)
		// announces an unfunded account instead of failing silently.
	}
	response := &controlplanev1.CompleteJoinResponse{
		ProviderId:               completed.ProviderID,
		Status:                   completed.Status,
		RegisteredAt:             timestamppb.New(completed.RegisteredAt),
		HeartbeatIntervalSeconds: uint32(s.heartbeatInterval / time.Second),
	}
	// ADR-027 §2: enrollment extends CompleteJoin rather than adding a new
	// step. tls_public_key is optional on the wire (a caller that doesn't
	// ask for mTLS enrollment isn't issued a certificate), but a caller
	// that DOES ask and finds no CA configured gets a loud error, not a
	// silently empty certificate_pem it would only discover was missing
	// once it tries to dial with it.
	// Without a certificate authority the join completes with no certificate. The key was signed and checked above, and an
	// Agent that enrols reports the missing certificate itself, so a Control Plane with no CA still takes its Agents.
	if len(request.TlsPublicKey) == ed25519.PublicKeySize && s.ca != nil {
		// A certificate is only issued while the challenge is live, including
		// on a retry answered from the stored completion. now was read before
		// registration, so a slow first join still gets its certificate.
		if !now.Before(challenge.ExpiresAt) {
			return nil, repositoryError(ErrChallengeExpired)
		}
		// a static identity (chain-verified, its name not a provider id) gets no leaf: nothing would name it, and the
		// Agent would throw it away.
		if peerID, _, chainVerified, ok := pki.PeerIdentity(ctx, s.ca); ok && chainVerified && !pki.IsProviderID(peerID) {
			return response, nil
		}
		issued, err := s.ca.IssueLeaf(completed.ProviderID, ed25519.PublicKey(request.TlsPublicKey), now, s.certificateLifetime())
		if err != nil {
			slog.Error("leaf certificate issuance failed", "provider_id", completed.ProviderID, "error", err)
			return nil, status.Error(codes.Internal, "certificate issuance failed")
		}
		if err := s.repository.RecordCertificate(ctx, issued.Serial, completed.ProviderID, challenge.Rotations, issued.ExpiresAt); err != nil {
			slog.Error("leaf certificate record failed", "provider_id", completed.ProviderID, "error", err)
			return nil, status.Error(codes.Internal, "certificate record failed")
		}
		response.CertificatePem = issued.CertificatePEM
		response.CertificateExpiresAt = timestamppb.New(issued.ExpiresAt)
	}
	return response, nil
}

func (s *Service) ReportHeartbeat(ctx context.Context, request *controlplanev1.ReportHeartbeatRequest) (*controlplanev1.ReportHeartbeatResponse, error) {
	if s.heartbeats == nil {
		return nil, status.Error(codes.Unavailable, "heartbeat cache is unavailable")
	}
	if err := validateHeartbeat(request, s.now().UTC()); err != nil {
		return nil, status.Error(codes.InvalidArgument, err.Error())
	}
	if err := s.checkHeartbeatPeer(ctx, request.Payload.ProviderId); err != nil {
		return nil, err
	}
	payloadBytes, err := proto.MarshalOptions{Deterministic: true}.Marshal(request.Payload)
	if err != nil {
		return nil, status.Error(codes.InvalidArgument, "invalid heartbeat payload")
	}
	signed := append([]byte(heartbeatDomain), payloadBytes...)
	identity, verified, err := s.identityWithRefresh(ctx, request.Payload.ProviderId, func(publicKey []byte) bool {
		return len(publicKey) == ed25519.PublicKeySize && ed25519.Verify(ed25519.PublicKey(publicKey), signed, request.Signature)
	})
	if err != nil {
		return nil, repositoryError(err)
	}
	if identity.Status != sharedv1.NodeStatus_NODE_STATUS_ACTIVE {
		return nil, status.Error(codes.FailedPrecondition, "provider is not active")
	}
	if !verified {
		return nil, status.Error(codes.Unauthenticated, "invalid heartbeat signature")
	}
	payloadHash := sha256.Sum256(payloadBytes)
	if err := s.heartbeats.Accept(ctx, request.Payload.ProviderId, request.Payload.RequestId, request.Payload.Sequence, payloadHash, payloadBytes, defaultHeartbeatTTL); err != nil {
		return nil, repositoryError(err)
	}
	s.recordBandwidthUsage(ctx, request.Payload.ProviderId, request.Payload.WorkloadBandwidth)
	// ADR-028 §4: reconciled synchronously, before this RPC returns its
	// response -- not a separate async pass -- so "the Control Plane
	// never dispatches a new command against stale state" holds by
	// construction: internal/orchestrator's dispatch path only ever acts
	// on the Postgres state this call just updated.
	s.reconcileWorkloadStatus(ctx, request.Payload.ProviderId, request.Payload.WorkloadStatus)
	now := s.now().UTC()
	return &controlplanev1.ReportHeartbeatResponse{
		Status:               sharedv1.NodeStatus_NODE_STATUS_ACTIVE,
		AcceptedAt:           timestamppb.New(now),
		NextHeartbeatSeconds: uint32(s.heartbeatInterval / time.Second),
		ActiveValidators:     s.activeValidators(ctx),
	}, nil
}

// checkHeartbeatPeer requires a heartbeat sent with a CA-issued provider
// certificate to name the provider that certificate was issued to. Issued
// certificates carry the provider_id as their Common Name. A CA-signed
// certificate with any other name is an operator-provisioned static identity
// (ADR-027 §6, e.g. the dev stack's client.crt) and names no provider.
// Self-signed bootstrap connections never reach this RPC: pki's interceptor
// limits them to BeginJoin and CompleteJoin.
func (s *Service) checkHeartbeatPeer(ctx context.Context, providerID string) error {
	if s.ca == nil {
		return nil
	}
	peerID, _, chainVerified, ok := pki.PeerIdentity(ctx, s.ca)
	if ok && chainVerified && isProviderID(peerID) && peerID != providerID {
		return status.Error(codes.Unauthenticated, "provider_id does not match this connection's certificate identity")
	}
	return nil
}

// isProviderID reports whether value has the shape of a provider_id: the
// lowercase hexadecimal SHA-256 of the identity key.
func isProviderID(value string) bool {
	decoded, err := hex.DecodeString(value)
	return err == nil && len(decoded) == sha256.Size && hex.EncodeToString(decoded) == value
}

// activeValidators reads the current active Network Validator set for the
// heartbeat response. A read failure (chain unreachable, RPC error) or an
// unset source degrades to an empty list rather than failing the
// heartbeat -- liveness (this RPC's core job) must not depend on chain
// availability. Logged at warn, not error: an Agent temporarily missing a
// refreshed allowlist is a availability/degraded-mode concern, not a bug.
func (s *Service) activeValidators(ctx context.Context) [][]byte {
	if s.validators == nil {
		return nil
	}
	accounts, err := s.validators.LatestActiveValidatorKeys(ctx)
	if err != nil {
		slog.Warn("active validator set unavailable; pushing empty allowlist", "error", err)
		return nil
	}
	keys := make([][]byte, len(accounts))
	for i, account := range accounts {
		keys[i] = bytes.Clone(account[:])
	}
	return keys
}

// reconcileWorkloadStatus is ReportHeartbeat's ADR-028 §4 side-effect: a
// reconciliation failure (Postgres error, etc.) is logged at warn and does
// not fail the heartbeat -- see WorkloadReconciler's doc comment for the
// reasoning. Skipped entirely when unset (nil workloadReconciler), the
// same optional-dependency shape as activeValidators/recordBandwidthUsage
// above.
func (s *Service) reconcileWorkloadStatus(ctx context.Context, providerID string, statuses []*controlplanev1.WorkloadStatusSummary) {
	if s.workloadReconciler == nil || len(statuses) == 0 {
		return
	}
	if err := s.workloadReconciler.ReconcileWorkloadStatus(ctx, providerID, statuses); err != nil {
		slog.Warn("workload status reconciliation failed", "provider_id", providerID, "error", err)
	}
}

// maxWorkloadStatusEntriesPerHeartbeat mirrors
// maxWorkloadBandwidthEntriesPerHeartbeat's reasoning (bandwidth.go):
// bounded by the Agent's own max_workloads setting (default 8), but the
// Control Plane enforces its own generous ceiling regardless, so a
// legitimate Agent with a higher configured limit is never rejected while
// a wildly out-of-proportion payload (bug or abuse) still is.
const maxWorkloadStatusEntriesPerHeartbeat = 256

// validateWorkloadStatus checks the structural shape of each
// workload_status entry ADR-028 §4 adds to the heartbeat payload. Mirrors
// validateWorkloadBandwidth's shape and reasoning (bandwidth.go):
// malformed entries fail the whole heartbeat up front, the same way any
// other malformed top-level field already does.
func validateWorkloadStatus(entries []*controlplanev1.WorkloadStatusSummary) error {
	if len(entries) > maxWorkloadStatusEntriesPerHeartbeat {
		return errors.New("workload_status exceeds the maximum entries per heartbeat")
	}
	for _, entry := range entries {
		if entry == nil {
			return errors.New("workload_status entries must not be nil")
		}
		if _, err := uuid.Parse(entry.WorkloadId); err != nil {
			return errors.New("workload_status[].workload_id must be a UUID")
		}
	}
	return nil
}

func validateHeartbeat(request *controlplanev1.ReportHeartbeatRequest, now time.Time) error {
	if request == nil || request.Payload == nil {
		return errors.New("payload is required")
	}
	if len(request.Payload.ProtoReflect().GetUnknown()) != 0 {
		return errors.New("payload contains unknown fields")
	}
	if _, err := uuid.Parse(request.Payload.RequestId); err != nil {
		return errors.New("request_id must be a UUID")
	}
	if len(request.Payload.ProviderId) != sha256.Size*2 {
		return errors.New("provider_id must be a 64-character hexadecimal identifier")
	}
	if _, err := hex.DecodeString(request.Payload.ProviderId); err != nil {
		return errors.New("provider_id must be lowercase hexadecimal")
	}
	if request.Payload.ProviderId != string(bytes.ToLower([]byte(request.Payload.ProviderId))) {
		return errors.New("provider_id must be lowercase hexadecimal")
	}
	if request.Payload.Sequence == 0 {
		return errors.New("sequence must be positive")
	}
	if err := request.Payload.ObservedAt.CheckValid(); err != nil {
		return errors.New("observed_at must be a valid timestamp")
	}
	observedAt := request.Payload.ObservedAt.AsTime()
	if observedAt.Before(now.Add(-maxHeartbeatClockSkew)) || observedAt.After(now.Add(maxHeartbeatClockSkew)) {
		return errors.New("observed_at is outside the allowed clock skew")
	}
	if request.Payload.Capabilities == nil {
		return errors.New("capabilities are required")
	}
	if err := validateCapabilities(request.Payload.Capabilities); err != nil {
		return err
	}
	if err := validateWorkloadBandwidth(request.Payload.WorkloadBandwidth); err != nil {
		return err
	}
	if err := validateWorkloadStatus(request.Payload.WorkloadStatus); err != nil {
		return err
	}
	if len(request.Signature) != ed25519.SignatureSize {
		return fmt.Errorf("signature must be %d bytes", ed25519.SignatureSize)
	}
	return nil
}

func validateBeginJoin(request *controlplanev1.BeginJoinRequest, allowInternal bool) error {
	if request == nil {
		return errors.New("request is required")
	}
	if _, err := uuid.Parse(request.RequestId); err != nil {
		return errors.New("request_id must be a UUID")
	}
	if len(request.PublicKey) != ed25519.PublicKeySize {
		return fmt.Errorf("public_key must be %d bytes", ed25519.PublicKeySize)
	}
	if len(request.Account) != ed25519.PublicKeySize {
		return fmt.Errorf("account must be %d bytes", ed25519.PublicKeySize)
	}
	if request.JoinVersion != joinVersion {
		return fmt.Errorf("update the Agent to join version %d", joinVersion)
	}
	if request.Rotations > math.MaxUint32 {
		return errors.New("rotations must fit in 32 bits: the chain counts rotations as u32")
	}
	if err := validateCompositePublicKey(request.PublicKey, request.CompositePublicKey); err != nil {
		return err
	}
	if request.ProtocolVersion != "1" {
		return errors.New("unsupported protocol_version")
	}
	if request.AgentVersion == "" || len(request.AgentVersion) > 64 {
		return errors.New("agent_version must contain 1 to 64 characters")
	}
	if request.AgentEndpoint != "" {
		endpoint, err := url.Parse(request.AgentEndpoint)
		if err != nil || endpoint.Scheme != "https" || endpoint.Hostname() == "" || endpoint.Port() == "" || endpoint.User != nil || endpoint.Path != "" || endpoint.RawQuery != "" || endpoint.Fragment != "" || len(request.AgentEndpoint) > 256 {
			return errors.New("agent_endpoint must be an HTTPS host and explicit port without credentials or path")
		}
		if port, err := strconv.ParseUint(endpoint.Port(), 10, 16); err != nil || port == 0 {
			return errors.New("agent_endpoint must have a port from 1 to 65535")
		}
		// An address literal must be a public one: a provider must not steer the
		// Control Plane or its validators at this host's own private or loopback services.
		// Host names are not resolved here; that is a known limit.
		if ip := net.ParseIP(endpoint.Hostname()); ip != nil && !allowInternal && internalAddress(ip) {
			return errors.New("agent_endpoint must not be a private, loopback or link-local address")
		}
	}
	return nil
}

// internalAddress reports whether ip is not a public unicast address.
func internalAddress(ip net.IP) bool { return dialtarget.IsInternal(ip) }

// validateCompositePublicKey checks the optional ADR-050 composite identity
// key: it must be an Ed25519 + ML-DSA-65 key (the Agent identity's default
// parameter set) whose Ed25519 half IS the identity public key, so the
// provider id and the on-chain account never diverge from it.
func validateCompositePublicKey(identity, composite []byte) error {
	if len(composite) == 0 {
		return nil
	}
	ps, err := compositesig.ParamSetOfPublicKey(composite)
	if err != nil || ps != compositesig.Composite65 {
		return fmt.Errorf("composite_public_key must be an Ed25519+ML-DSA-65 key of %d bytes", compositesig.Composite65.PublicKeySize())
	}
	if !bytes.Equal(composite[:ed25519.PublicKeySize], identity) {
		return errors.New("composite_public_key must start with public_key")
	}
	return nil
}

func validateCompleteJoin(request *controlplanev1.CompleteJoinRequest) error {
	if request == nil {
		return errors.New("request is required")
	}
	if _, err := uuid.Parse(request.RequestId); err != nil {
		return errors.New("request_id must be a UUID")
	}
	if _, err := uuid.Parse(request.ChallengeId); err != nil {
		return errors.New("challenge_id must be a UUID")
	}
	if len(request.ChallengeSignature) != ed25519.SignatureSize {
		return fmt.Errorf("challenge_signature must be %d bytes", ed25519.SignatureSize)
	}
	if n := len(request.CompositeSignature); n != 0 && n != compositesig.Composite65.SignatureSize() {
		return fmt.Errorf("composite_signature must be empty or %d bytes", compositesig.Composite65.SignatureSize())
	}
	if request.Capabilities == nil {
		return errors.New("capabilities are required")
	}
	if err := validateCapabilities(request.Capabilities); err != nil {
		return err
	}
	// ADR-027 §2: optional -- a caller not asking for mTLS enrollment
	// leaves this empty. When set, it must be exactly a raw Ed25519 public
	// key; anything else is a malformed request, not "no key requested."
	if len(request.TlsPublicKey) != 0 && len(request.TlsPublicKey) != ed25519.PublicKeySize {
		return fmt.Errorf("tls_public_key must be empty or %d bytes", ed25519.PublicKeySize)
	}
	return nil
}

func validateCapabilities(capabilities *sharedv1.ResourceCapability) error {
	if math.IsNaN(float64(capabilities.CpuTotal)) || math.IsInf(float64(capabilities.CpuTotal), 0) || capabilities.CpuTotal <= 0 {
		return errors.New("cpu_total must be a finite positive value")
	}
	if math.IsNaN(float64(capabilities.CpuAvailable)) || math.IsInf(float64(capabilities.CpuAvailable), 0) || capabilities.CpuAvailable < 0 || capabilities.CpuAvailable > capabilities.CpuTotal {
		return errors.New("cpu_available must be finite and between zero and cpu_total")
	}
	if capabilities.RamTotalMb <= 0 || capabilities.RamAvailableMb < 0 || capabilities.RamAvailableMb > capabilities.RamTotalMb {
		return errors.New("RAM values are inconsistent")
	}
	if capabilities.StorageTotalGb < 0 || capabilities.StorageAvailableGb < 0 || capabilities.StorageAvailableGb > capabilities.StorageTotalGb {
		return errors.New("storage values are inconsistent")
	}
	return nil
}

func beginRequestHash(request *controlplanev1.BeginJoinRequest) [32]byte {
	hash := sha256.New()
	hash.Write(request.Account)
	var fixed [12]byte
	binary.BigEndian.PutUint64(fixed[:8], request.Rotations)
	binary.BigEndian.PutUint32(fixed[8:], request.JoinVersion)
	hash.Write(fixed[:])
	hash.Write(request.PublicKey)
	hash.Write([]byte{0})
	hash.Write([]byte(request.ProtocolVersion))
	hash.Write([]byte{0})
	hash.Write([]byte(request.AgentVersion))
	hash.Write([]byte{0})
	hash.Write([]byte(request.AgentEndpoint))
	if len(request.CompositePublicKey) > 0 {
		// Only hashed when present, so a legacy request keeps its
		// pre-ADR-050 hash and an in-flight challenge survives a deploy.
		hash.Write([]byte{0})
		hash.Write(request.CompositePublicKey)
	}
	var result [32]byte
	copy(result[:], hash.Sum(nil))
	return result
}

func completeRequestHash(request *controlplanev1.CompleteJoinRequest, capabilities []byte) [32]byte {
	hash := sha256.New()
	hash.Write([]byte(request.ChallengeId))
	hash.Write([]byte{0})
	hash.Write(request.ChallengeSignature)
	hash.Write([]byte{0})
	hash.Write(capabilities)
	if len(request.CompositeSignature) > 0 {
		hash.Write([]byte{0})
		hash.Write(request.CompositeSignature)
		if request.TlsChannelBinding {
			hash.Write([]byte{1})
		}
	}
	var result [32]byte
	copy(result[:], hash.Sum(nil))
	// Applied over the fixed-width digest so it cannot be confused with the
	// variable-length fields above, and only when present, so a request
	// without a TLS key keeps the same hash across a deploy.
	// Always applied in v2: the TLS key is part of the signed join, so it is part of the request's identity too.
	input := append([]byte(completeTLSKeyDomain), result[:]...)
	result = sha256.Sum256(append(input, request.TlsPublicKey...))
	return result
}

func repositoryError(err error) error {
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) {
		switch pgErr.Code {
		case "40001":
			return status.Error(codes.Unavailable, "the join conflicted with a concurrent write: retry the join")
		case "23505":
			return status.Error(codes.FailedPrecondition, "the join conflicts with a stored record: begin the join again")
		}
	}
	switch {
	case errors.Is(err, ErrConflict), errors.Is(err, ErrChallengeConsumed):
		return status.Error(codes.AlreadyExists, err.Error())
	case errors.Is(err, ErrProviderRevoked):
		return status.Error(codes.PermissionDenied, err.Error())
	case errors.Is(err, ErrCompositeKeyMismatch), errors.Is(err, ErrKeyHeldElsewhere),
		errors.Is(err, ErrKeyChangedAtCounter), errors.Is(err, ErrPendingNeedsComposite):
		return status.Error(codes.FailedPrecondition, err.Error())
	case errors.Is(err, ErrChainReadStale):
		return status.Error(codes.Unavailable, err.Error())
	case errors.Is(err, ErrTooManyNeverActive):
		return status.Error(codes.FailedPrecondition, err.Error())
	case errors.Is(err, ErrKeyNotInForce), errors.Is(err, ErrKeyReadStale):
		return status.Error(codes.FailedPrecondition, err.Error())
	case errors.Is(err, ErrChallengeNotFound):
		return status.Error(codes.NotFound, err.Error())
	case errors.Is(err, ErrProviderNotFound):
		return status.Error(codes.NotFound, err.Error())
	case errors.Is(err, ErrHeartbeatReplay):
		return status.Error(codes.FailedPrecondition, err.Error())
	case errors.Is(err, ErrChallengeExpired):
		return status.Error(codes.DeadlineExceeded, err.Error())
	default:
		return status.Error(codes.Internal, "provider join persistence failed")
	}
}
