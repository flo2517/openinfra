package networkvalidator

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/google/uuid"
	"github.com/openinfra/network/internal/blockchainbridge"
	"github.com/openinfra/network/internal/pki"
	agentv1 "github.com/openinfra/network/protocol/generated/go/agent/v1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
)

// challengeDomain must byte-for-byte match agent-api's CHALLENGE_DOMAIN
// constant (provider-agent/crates/agent-api/src/lib.rs) -- re-derived
// directly from that source, not assumed from any summary, since a
// mismatch here silently breaks every signature verification.
var challengeDomain = []byte("openinfra-availability-proof-v1\x00")

// challengePayloadSize is the size of the random bytes sent as a
// challenge's payload -- "a few hundred bytes" per this task's spec, and
// bounded well under agent-api's MAX_CHALLENGE_PAYLOAD (4096).
const challengePayloadSize = 256

// DefaultDialTimeout/DefaultChallengeTimeout: mirroring
// pallets/availability's existing binary "within deadline or not"
// philosophy (ADR-011 §2's "a response after the deadline is rejected"),
// this validator enforces one bounded deadline on the whole
// dial-plus-RPC round trip rather than grading latency. A few seconds is
// generous enough for a healthy Agent on a local or lightly loaded WAN
// link, tight enough that one unresponsive Agent can't stall a polling
// tick for long.
const (
	DefaultDialTimeout      = 5 * time.Second
	DefaultChallengeTimeout = 8 * time.Second
)

// ChallengeResult is the bounded, integer-only local scoring outcome for
// one (provider, dimension) challenge -- shaped directly for
// Registrar.SubmitEvidence's arguments (score_bps, sample_count,
// payload_hash).
type ChallengeResult struct {
	ScoreBps    uint16
	SampleCount uint32
	PayloadHash [32]byte
	// Reason is human-readable, for logging only -- ADR-011 §5 and this
	// task's spec both call for binary pass/fail scoring on-chain
	// ("don't try to distinguish these for scoring purposes"), but
	// logging *why* a challenge scored zero (unreachable vs. bad hash vs.
	// bad signature vs. timeout) is exactly the auditability this whole
	// loop exists for.
	Reason string
	// Unscored means this challenge could not be judged at all, as
	// distinct from judged-and-failed (ScoreBps == failingScoreBps).
	//
	// The case that forced this distinction: MeasureBandwidth scores
	// measured throughput against the provider's *own declared*
	// capacity, and when no declared figure is available there is
	// nothing to compare against. Scoring that as a pass writes a
	// verified-looking 10_000 into consensus state on the strength of no
	// verification at all -- precisely the false success ADR-011 forbids
	// -- while scoring it as a fail would punish a provider for a gap in
	// our own discovery data.
	//
	// Neither is honest, so an unscored result is not submitted: the
	// round simply goes without this validator's evidence, which the
	// quorum machinery and the dashboard already represent as
	// under-attested rather than as a verdict.
	//
	// Callers must check Unscored before reading ScoreBps: an unscored
	// result leaves ScoreBps at its zero value, numerically identical to
	// failingScoreBps. Today's only caller (challengeAndSubmit) already
	// checks Unscored first and never reads ScoreBps otherwise -- this
	// comment is for the next one.
	Unscored bool
}

// passingScoreBps/failingScoreBps are pallet-network-validator's
// score_bps unit (basis points, 0..=10_000): a full pass or nothing,
// never a float, never a partial credit in this first version.
const (
	passingScoreBps uint16 = 10_000
	failingScoreBps uint16 = 0
)

// ChallengeClientConfig configures dialing an Agent's mTLS gRPC server.
type ChallengeClientConfig struct {
	Resolver *EndpointResolver
	// Records, if non-nil, is asked first for the provider's endpoint from its
	// signed endpoint record (ADR-013 amendment §2), keyed on the account. The
	// dashboard Resolver is used only when Records knows no valid record.
	Records *RecordReader
	// AllowPrivateEndpoints is the dev option: an endpoint in a private or other
	// non-public range is dialed. Off in production (RR3).
	AllowPrivateEndpoints bool
	// NoDashboardFallback turns the dashboard fallback off: a provider with no
	// signed record ever held is not dialed (a challenge that cannot be attempted).
	// The K6 suite sets it, so a run cannot pass through the dashboard.
	NoDashboardFallback bool
	// ClientCertificate is presented as this validator's mTLS client
	// identity -- see blockchainbridge.Registrar.ClientIdentity.
	ClientCertificate tls.Certificate
	// AgentServerCAPool, if non-nil, verifies an Agent's TLS server
	// certificate against it. If nil, the connection uses
	// InsecureSkipVerify -- a real, named security gap; see the doc
	// comment on callSolveChallenge below and this PR's description for
	// the full trust-model discussion, and cmd/networkvalidator's
	// --agent-ca-file flag for how an operator supplies a CA pool instead.
	AgentServerCAPool *x509.CertPool
	DialTimeout       time.Duration
	ChallengeTimeout  time.Duration
	// BandwidthProbesPerRound is ADR-025 §1's multi-point defense against
	// a provider that detects a single probe and temporarily boosts
	// bandwidth for its duration: MeasureBandwidth runs this many
	// independent probes and scores the minimum measured throughput
	// across all of them, not just one sample. Defaults to
	// DefaultBandwidthProbesPerRound.
	BandwidthProbesPerRound int
}

// ChallengeClient calls an Agent's SolveChallenge RPC over mTLS and
// scores the response, per ADR-013 §4/steps 7-8 of issue #78's slice 4.
type ChallengeClient struct {
	config ChallengeClientConfig
	// keysMu guards the keys the chain gives the live providers, from the last finalized read that was taken.
	keysMu   sync.Mutex
	keys     map[[32]byte][32]byte
	keysHead uint64
	keysRead bool
}

// SetSigningKeys takes the key the chain gives each live provider, from one finalized read. A dashboard answer is
// checked against these keys before the answer is dialed. A list at an older head than the one held is not taken.
func (c *ChallengeClient) SetSigningKeys(list blockchainbridge.LiveList) {
	keys := make(map[[32]byte][32]byte, len(list.Live))
	for account, provider := range list.Live {
		keys[account] = provider.Key
	}
	c.keysMu.Lock()
	defer c.keysMu.Unlock()
	if c.keysRead && list.Head < c.keysHead {
		return
	}
	c.keys = keys
	c.keysHead = list.Head
	c.keysRead = true
}

// chainKeyOf is the key the chain gives account: the account itself when the last read lists it with no key.
// Before any read the key is unknown, and the answer cannot be checked.
func (c *ChallengeClient) chainKeyOf(account [32]byte) ([32]byte, error) {
	c.keysMu.Lock()
	defer c.keysMu.Unlock()
	if !c.keysRead {
		return [32]byte{}, errors.New("no finalized key list has been read yet")
	}
	if key, ok := c.keys[account]; ok {
		return key, nil
	}
	return account, nil
}

// checkDashboardKey refuses a dashboard answer whose key is not the one the chain gives the provider. The dashboard
// is not trusted for keys: its answer is dialed, and scored, only when the key matches. The refusal is an error that
// says the provider could not be attempted, never a score.
func (c *ChallengeClient) checkDashboardKey(providerID string, account *[32]byte, key ed25519.PublicKey) error {
	if account == nil {
		// Without an account the provider id is the hash of its key.
		sum := sha256.Sum256(key)
		if !strings.EqualFold(hex.EncodeToString(sum[:]), providerID) {
			return fmt.Errorf("provider %s: the dashboard's key is not the one its id names; not dialed", providerID)
		}
		return nil
	}
	want, err := c.chainKeyOf(*account)
	if err != nil {
		return fmt.Errorf("provider %s: %w; not dialed", providerID, err)
	}
	if !bytes.Equal(key, want[:]) {
		return fmt.Errorf("provider %s: the dashboard's key is not the one the chain gives it; not dialed", providerID)
	}
	return nil
}

func NewChallengeClient(config ChallengeClientConfig) *ChallengeClient {
	if config.DialTimeout == 0 {
		config.DialTimeout = DefaultDialTimeout
	}
	if config.ChallengeTimeout == 0 {
		config.ChallengeTimeout = DefaultChallengeTimeout
	}
	if config.BandwidthProbesPerRound == 0 {
		config.BandwidthProbesPerRound = DefaultBandwidthProbesPerRound
	}
	return &ChallengeClient{config: config}
}

// errBadSignedEndpoint: the provider signed a record that verifies and fails the
// endpoint rule (RR9c). The provider's own answer: a failed challenge.
var errBadSignedEndpoint = errors.New("the provider's signed endpoint record fails the endpoint rule")

// errNoSignedRecord: the provider is listed and has no signed record held, and the
// dashboard fallback is off (VALIDATOR_DASHBOARD_FALLBACK=off). See challenge.
var errNoSignedRecord = errors.New("no signed endpoint record")

// endpointFor returns the Agent endpoint for a provider. A held record is the
// answer, expired or not: the dashboard replaces a record only when the reader
// never held one (SourceNone), and a provider the chain does not list is not
// dialed at all.
func (c *ChallengeClient) endpointFor(ctx context.Context, providerID string, account *[32]byte, registered bool) (AgentEndpoint, error) {
	if account != nil && c.config.Records != nil {
		endpoint, source := c.config.Records.Endpoint(ctx, *account, registered)
		switch source {
		case SourceRecord, SourceExpired:
			acct := *account
			endpoint.refresh = func(ctx context.Context) (AgentEndpoint, bool) {
				fresh, src := c.config.Records.Refresh(ctx, acct, registered)
				return fresh, src == SourceRecord || src == SourceExpired
			}
			return endpoint, nil
		case SourceNotLive:
			return AgentEndpoint{}, fmt.Errorf("provider %s is not Verified or Active on the chain; not dialed", providerID)
		case SourceNone:
			if c.config.NoDashboardFallback {
				return AgentEndpoint{}, fmt.Errorf("provider %s has no signed endpoint record and the dashboard fallback is off; not dialed (%s): %w", providerID, endpoint.answers, errNoSignedRecord)
			}
		case SourceRefused:
			// RR9c: the provider published a record the validator refuses. It is not
			// dialed, and the dashboard is not asked for it.
			return AgentEndpoint{}, fmt.Errorf("provider %s (%s): %w", providerID, endpoint.answers, errBadSignedEndpoint)
		case SourceUnanswered:
			// RR9b: a mailbox did not answer, so the lack of a record is not the
			// provider's fault. Not dialed and not scored; the caller tries again later.
			if c.config.NoDashboardFallback {
				return AgentEndpoint{}, fmt.Errorf("provider %s: no mailbox answered for its record and the dashboard fallback is off; not dialed", providerID)
			}
		}
	}
	endpoint, err := c.config.Resolver.Resolve(ctx, providerID)
	if err != nil {
		return endpoint, err
	}
	if err := c.checkDashboardKey(providerID, account, endpoint.PublicKey); err != nil {
		return AgentEndpoint{}, err
	}
	return endpoint, nil
}

// Challenge resolves providerID's Agent endpoint, dials it over mTLS,
// sends a fresh randomized challenge for dimension, and verifies the
// response. It never returns a non-nil error for a challenge that simply
// failed (unreachable Agent, bad hash, bad signature, timeout) -- those
// are all reported as a ChallengeResult with ScoreBps == 0 and a
// human-readable Reason, per this task's "binary pass/fail, don't
// distinguish failure modes on-chain, do log them" design. A non-nil
// error means resolution or challenge construction itself could not be
// attempted at all (e.g. discovery failed, dimension is invalid) --
// distinct from "attempted and failed."
func (c *ChallengeClient) Challenge(ctx context.Context, providerID string, dimension blockchainbridge.ScoreDimension) (ChallengeResult, error) {
	return c.challenge(ctx, providerID, nil, false, dimension)
}

// ChallengeAccount is Challenge keyed on the provider's chain account: the
// endpoint comes from its signed record when one is held. registered reports
// whether the chain lists the account as Verified or Active.
func (c *ChallengeClient) ChallengeAccount(ctx context.Context, account [32]byte, registered bool, dimension blockchainbridge.ScoreDimension) (ChallengeResult, error) {
	return c.challenge(ctx, providerIDHex(account), &account, registered, dimension)
}

func (c *ChallengeClient) challenge(ctx context.Context, providerID string, account *[32]byte, registered bool, dimension blockchainbridge.ScoreDimension) (ChallengeResult, error) {
	challengeType, err := challengeTypeForDimension(dimension)
	if err != nil {
		return ChallengeResult{}, err
	}
	endpoint, err := c.endpointFor(ctx, providerID, account, registered)
	if err != nil {
		// errNoSignedRecord is returned as is (wrapped): the caller decides whether
		// a provider with no record is scored failed (see run.go, RR9b).
		return ChallengeResult{}, fmt.Errorf("resolve agent endpoint for provider %s: %w", providerID, err)
	}

	payload := make([]byte, challengePayloadSize)
	if _, err := rand.Read(payload); err != nil {
		return ChallengeResult{}, fmt.Errorf("generate challenge payload: %w", err)
	}
	payloadHash := sha256.Sum256(payload)
	challengeID := uuid.NewString()

	callCtx, cancel := context.WithTimeout(ctx, c.config.DialTimeout+c.config.ChallengeTimeout)
	defer cancel()

	response, err := c.callSolveChallenge(callCtx, endpoint, challengeID, challengeType, payload)
	if err != nil {
		return ChallengeResult{ScoreBps: failingScoreBps, SampleCount: 1, PayloadHash: payloadHash, Reason: err.Error()}, nil
	}

	if response.ChallengeId != challengeID {
		return ChallengeResult{ScoreBps: failingScoreBps, SampleCount: 1, PayloadHash: payloadHash, Reason: "response challenge_id does not match the request"}, nil
	}
	if len(response.Result) != sha256.Size {
		return ChallengeResult{ScoreBps: failingScoreBps, SampleCount: 1, PayloadHash: payloadHash, Reason: "response result has an unexpected length"}, nil
	}
	if !bytes.Equal(response.Result, payloadHash[:]) {
		return ChallengeResult{ScoreBps: failingScoreBps, SampleCount: 1, PayloadHash: payloadHash, Reason: "response result does not match SHA256(payload)"}, nil
	}
	signed := signedChallengeBytes(challengeID, int32(challengeType), response.Result)
	if !ed25519.Verify(endpoint.PublicKey, signed, response.Signature) {
		return ChallengeResult{ScoreBps: failingScoreBps, SampleCount: 1, PayloadHash: payloadHash, Reason: "signature verification failed"}, nil
	}
	return ChallengeResult{ScoreBps: passingScoreBps, SampleCount: 1, PayloadHash: payloadHash, Reason: "ok"}, nil
}

// callSolveChallenge dials endpoint.AgentEndpoint and issues one
// SolveChallenge RPC.
//
// Agent server-certificate trust (ADR-013 step 7's open design question,
// resolved here): the Control Plane's own existing Agent client
// (internal/agentmanager.NewMTLSClient) verifies an Agent's server
// certificate by chaining it to a CA file the Control Plane operator
// already possesses (AGENT_CLIENT_TLS_CA_FILE in this repo's dev
// deployment) -- but an independently operated Network Validator, by
// ADR-013's own premise, is a separate operator who does not necessarily
// have that CA file out of band. A CA's *public* certificate is not
// secret (that is the entire point of a CA certificate -- it exists to be
// distributed and used exactly this way), so the most correct fix is for
// the Control Plane operator to publish it somewhere a validator operator
// can fetch it and pass it via --agent-ca-file (config.AgentServerCAPool
// non-nil): this gets full TLS server authentication, identical in
// strength to what the Control Plane's own Agent client already gets.
// But this slice does not add a publishing channel for that CA
// certificate (e.g. extending the dashboard's agent-endpoint response,
// or a dedicated endpoint) -- that's a reasonable, small follow-up, not
// attempted here since it wasn't asked for. Without --agent-ca-file, this
// method falls back to InsecureSkipVerify: true, meaning the TLS
// handshake does not authenticate *which* server it connected to at all.
// This is a real, intentionally named security gap, not a silent one:
// the mTLS *client* side (this validator authenticating itself to the
// Agent) is unaffected and stays fully verified via the Agent's own
// allowlist check; what's weakened is only this validator's assurance
// that it is really talking to the Agent it thinks it is, which matters
// because a spoofed "Agent" could feed a validator a fabricated passing
// SolveChallenge response. The signature check in Challenge() partially
// mitigates this in practice (a spoofing party would also need the real
// Agent's Ed25519 private key to produce a response that then verifies),
// but that is a mitigation, not a substitute for real transport
// authentication, and is called out here loudly per this task's explicit
// instructions rather than shipped silently.
func (c *ChallengeClient) callSolveChallenge(ctx context.Context, endpoint AgentEndpoint, challengeID string, challengeType agentv1.SolveChallengeRequest_Type, payload []byte) (*agentv1.SolveChallengeResponse, error) {
	connection, err := c.dial(ctx, endpoint)
	if err != nil {
		return nil, err
	}
	defer connection.Close()

	client := agentv1.NewProviderAgentServiceClient(connection)
	requestCtx, requestCancel := context.WithTimeout(ctx, c.config.ChallengeTimeout)
	defer requestCancel()
	response, err := client.SolveChallenge(requestCtx, &agentv1.SolveChallengeRequest{
		ChallengeId: challengeID,
		Type:        challengeType,
		Payload:     payload,
	})
	if err != nil {
		return nil, fmt.Errorf("SolveChallenge RPC: %w", err)
	}
	return response, nil
}

// dial establishes the mTLS gRPC connection callSolveChallenge and (ADR-
// 015) callMeasureBandwidth both dial identically -- factored out purely
// to avoid duplicating the trust-model logic documented above between
// the two call sites; the security discussion in callSolveChallenge's
// doc comment applies unchanged to every caller of dial.
func (c *ChallengeClient) dial(ctx context.Context, endpoint AgentEndpoint) (*grpc.ClientConn, error) {
	connection, mismatch, err := c.dialOnce(ctx, endpoint)
	if err != nil && mismatch && endpoint.refresh != nil {
		// RR4: the Agent's key does not match the pin in the record. One fresh
		// read, and one more dial if the pin changed.
		if fresh, ok := endpoint.refresh(ctx); ok && fresh.KeyPin != endpoint.KeyPin {
			connection, _, err = c.dialOnce(ctx, fresh)
		}
	}
	return connection, err
}

// dialOnce resolves the endpoint's host once, refuses the whole endpoint if any
// address it resolves to is not public (RR3), and dials the first checked address
// with the name kept for certificate verification. mismatch reports a key that
// does not match the record's pin.
func (c *ChallengeClient) dialOnce(ctx context.Context, endpoint AgentEndpoint) (connection *grpc.ClientConn, mismatch bool, err error) {
	host, port := endpoint.Host, endpoint.Port
	if host == "" {
		parsed, parseErr := url.Parse(endpoint.AgentEndpoint)
		if parseErr != nil || parsed.Scheme != "https" || parsed.Hostname() == "" {
			return nil, false, fmt.Errorf("agent endpoint %q is not a valid https address", endpoint.AgentEndpoint)
		}
		number, _ := strconv.ParseUint(parsed.Port(), 10, 16)
		host, port = parsed.Hostname(), uint16(number)
	}
	if port == 0 {
		return nil, false, fmt.Errorf("agent endpoint %q has no port", host)
	}

	dialCtx, cancel := context.WithTimeout(ctx, c.config.DialTimeout)
	defer cancel()
	addrs, err := resolveAgentAddrs(dialCtx, host)
	if err != nil {
		return nil, false, err
	}
	for _, addr := range addrs {
		if !addressAllowed(addr, c.config.AllowPrivateEndpoints) {
			return nil, false, fmt.Errorf("agent %s resolves to %s, which is not a public address; refused", host, addr)
		}
	}

	pin := endpoint.KeyPin
	unpinned := pin == [32]byte{}
	if unpinned {
		slog.Default().Warn("networkvalidator: the agent's key is not pinned; its record carries no pin", "host", host)
	}
	var pinMismatch atomic.Bool
	tlsConfig := &tls.Config{
		MinVersion:       tls.VersionTLS13,
		Certificates:     []tls.Certificate{c.config.ClientCertificate},
		ServerName:       host,
		CurvePreferences: pki.CurvePreferences(),
		VerifyConnection: func(state tls.ConnectionState) error {
			if err := pki.RequireEd25519Leaf(state); err != nil {
				return err
			}
			if unpinned {
				return nil
			}
			if sha256.Sum256(state.PeerCertificates[0].RawSubjectPublicKeyInfo) != pin {
				pinMismatch.Store(true)
				return errors.New("the agent's key does not match the pin in its record")
			}
			return nil
		},
	}
	if c.config.AgentServerCAPool != nil {
		tlsConfig.RootCAs = c.config.AgentServerCAPool
	} else {
		// See the package doc comment (AgentServerTrustGap) -- a named,
		// documented, loud gap, not a silent weakening.
		tlsConfig.InsecureSkipVerify = true //nolint:gosec // documented gap, see AgentServerTrustGap
	}

	target := net.JoinHostPort(addrs[0].String(), strconv.Itoa(int(port)))
	connection, err = grpc.DialContext(
		dialCtx, target,
		grpc.WithTransportCredentials(credentials.NewTLS(tlsConfig)),
		grpc.WithBlock(),
		// grpc-go's default per-message limit (4 MiB, both directions)
		// predates MeasureBandwidth (ADR-015) and would reject its whole
		// premise -- applied here (not just on the MeasureBandwidth call
		// site) since one dialed connection is shared by every RPC this
		// client issues, and every other RPC's messages are far smaller
		// than this limit regardless. Matches agent-api's own raised
		// server-side limit exactly (see agent-cli/src/main.rs's
		// BANDWIDTH_MESSAGE_SIZE_LIMIT).
		grpc.WithDefaultCallOptions(
			grpc.MaxCallRecvMsgSize(bandwidthMessageSizeLimit),
			grpc.MaxCallSendMsgSize(bandwidthMessageSizeLimit),
		),
	)
	if err != nil {
		return nil, pinMismatch.Load(), fmt.Errorf("dial agent %s: %w", host, err)
	}
	return connection, false, nil
}

// resolveAgentAddrs returns the addresses an endpoint host stands for: the literal
// itself, or every address the name resolves to (RR3).
func resolveAgentAddrs(ctx context.Context, host string) ([]netip.Addr, error) {
	if addr, err := netip.ParseAddr(host); err == nil {
		return []netip.Addr{addr}, nil
	}
	found, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	if err != nil {
		return nil, fmt.Errorf("resolve agent %s: %w", host, err)
	}
	if len(found) == 0 {
		return nil, fmt.Errorf("agent %s resolves to no address", host)
	}
	return found, nil
}

// signedChallengeBytes reproduces exactly what agent-api's solve_challenge
// handler signs (provider-agent/crates/agent-api/src/lib.rs):
//
//	CHALLENGE_DOMAIN ++ be_u32(len(challenge_id)) ++ challenge_id
//	  ++ be_u32(request.r#type) ++ result
//
// challengeType is passed as the raw int32 wire value (request.r#type in
// the Rust handler is the request's raw field, not the parsed/validated
// enum re-encoded) so a future non-contiguous enum change on either side
// can't silently desync this from what the Agent actually signed.
func signedChallengeBytes(challengeID string, challengeType int32, result []byte) []byte {
	signed := make([]byte, 0, len(challengeDomain)+4+len(challengeID)+4+len(result))
	signed = append(signed, challengeDomain...)
	signed = binary.BigEndian.AppendUint32(signed, uint32(len(challengeID)))
	signed = append(signed, challengeID...)
	signed = binary.BigEndian.AppendUint32(signed, uint32(challengeType))
	signed = append(signed, result...)
	return signed
}

func challengeTypeForDimension(dimension blockchainbridge.ScoreDimension) (agentv1.SolveChallengeRequest_Type, error) {
	switch dimension {
	case blockchainbridge.DimensionCompute:
		return agentv1.SolveChallengeRequest_TYPE_COMPUTE, nil
	case blockchainbridge.DimensionStorage:
		return agentv1.SolveChallengeRequest_TYPE_STORAGE, nil
	case blockchainbridge.DimensionNetwork:
		return agentv1.SolveChallengeRequest_TYPE_NETWORK, nil
	case blockchainbridge.DimensionAvailability:
		return agentv1.SolveChallengeRequest_TYPE_AVAILABILITY, nil
	case blockchainbridge.DimensionReliability:
		return agentv1.SolveChallengeRequest_TYPE_RELIABILITY, nil
	default:
		return agentv1.SolveChallengeRequest_TYPE_UNSPECIFIED, fmt.Errorf("unknown score dimension %d", dimension)
	}
}
