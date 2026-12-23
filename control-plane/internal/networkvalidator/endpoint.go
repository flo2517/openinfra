package networkvalidator

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/url"
	"strconv"
	"sync"
	"time"
)

// endpointLookupTimeout bounds the dashboard HTTP round trip. This is a
// discovery step, not the challenge itself -- kept short so one
// unreachable dashboard doesn't stall an entire polling tick.
const endpointLookupTimeout = 5 * time.Second

// AgentEndpoint is the dashboard's ADR-013 §2
// GET /api/v1/agent-endpoint/{provider_id} response, decoded.
type AgentEndpoint struct {
	AgentEndpoint string
	// Host and Port are the address the dial uses (RR1, RR3): a DNS name or an IP
	// literal, and the port. The dial resolves Host once and checks every address.
	Host string
	Port uint16
	// KeyPin is the SHA-256 of the Agent's TLS key from its signed record (RR4).
	// All zero means unpinned: the dial logs it and checks no pin.
	KeyPin    [32]byte
	PublicKey ed25519.PublicKey
	// refresh, set for an endpoint read from a record, asks the reader once for a
	// fresh record. The dial uses it after the Agent's key does not match the pin.
	refresh func(ctx context.Context) (AgentEndpoint, bool)
	// answers is what each mailbox said when no record was held (RR12), for the log.
	answers string
	// DeclaredIngressMbps/DeclaredEgressMbps are ADR-015 §5's "the
	// provider's own declared ResourceCapability.Bandwidth" -- the figure
	// MeasureBandwidth's measured throughput is scored against. Both are
	// 0 when the dashboard has no fresh heartbeat capability data for
	// this provider yet (see internal/dashboard/agentendpoint.go's
	// declaredBandwidth) -- indistinguishable here from "provider
	// declared 0 Mbps". Either way, MeasureBandwidth treats a non-positive
	// declared figure as "nothing to verify against" and returns
	// ChallengeResult.Unscored instead of a tolerance verdict -- not a
	// silent pass (the original bug this field's ambiguity caused) and
	// not a silent fail either. That guard applies whether or not the
	// probe itself succeeds: a provider with no declared capacity gets
	// Unscored even if its Agent is also unreachable, never a permanent
	// failing score for a judgement that was never possible in the first
	// place.
	DeclaredIngressMbps int32
	DeclaredEgressMbps  int32
}

// EndpointResolver looks up a provider's Agent network address and
// identity key through the Control Plane dashboard's unauthenticated,
// rate-limited discovery endpoint (internal/dashboard/agentendpoint.go).
// This is the piece ADR-013's Context section identifies as previously
// missing entirely: pallet-provider-registry stores no endpoint, so an
// independently operated validator has no other way to learn it.
//
// Answers are kept for a short time. The dashboard allows few lookups per
// minute and address, and a round asks for each provider once per dimension:
// without this, a few registered providers the dashboard does not know use up
// the allowance in every round, and those listed after them are never scored.
type EndpointResolver struct {
	baseURL string
	http    *http.Client

	mu      sync.Mutex
	answers map[string]endpointAnswer
	now     func() time.Time
}

// endpointAnswer is one kept dashboard answer: an endpoint, or that the
// dashboard has none.
type endpointAnswer struct {
	endpoint AgentEndpoint
	err      error
	until    time.Time
}

const (
	// endpointHold is about the time one round's challenges of a provider take.
	endpointHold = time.Minute
	// noEndpointHold delays the first score of a provider that has just joined
	// by this much at most.
	noEndpointHold = 2 * time.Minute
)

// NewEndpointResolver validates baseURL once at construction (an http/
// https URL with a host) rather than on every lookup.
func NewEndpointResolver(baseURL string) (*EndpointResolver, error) {
	parsed, err := url.Parse(baseURL)
	if err != nil {
		return nil, fmt.Errorf("parse dashboard base URL: %w", err)
	}
	if (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" {
		return nil, fmt.Errorf("dashboard base URL %q must be an absolute http(s) URL", baseURL)
	}
	return &EndpointResolver{
		baseURL: parsed.String(),
		http:    &http.Client{Timeout: endpointLookupTimeout},
		answers: map[string]endpointAnswer{},
		now:     time.Now,
	}, nil
}

// Resolve fetches {agent_endpoint, public_key} for providerID (the
// lowercase-hex sha256(public_key) identifier used throughout this
// codebase -- see internal/providerjoin/service.go's ProviderID
// derivation, which this matches exactly: not invented separately here).
// A 404 (unknown provider, or a provider with no advertised endpoint --
// the dashboard endpoint does not distinguish the two, see its own doc
// comment) is reported as a plain error; callers in the challenge loop
// should treat it as "cannot challenge this provider this tick" rather
// than a fatal condition.
//
// Every answer the dashboard gives about the provider is kept (see
// EndpointResolver), usable or not: a 200 for endpointHold, a 404 for
// noEndpointHold. No answer, or a refusal to give one, is asked again.
func (resolver *EndpointResolver) Resolve(ctx context.Context, providerID string) (AgentEndpoint, error) {
	resolver.mu.Lock()
	held, ok := resolver.answers[providerID]
	resolver.mu.Unlock()
	if ok && resolver.now().Before(held.until) {
		return held.endpoint, held.err
	}
	endpoint, status, err := resolver.lookup(ctx, providerID)
	var hold time.Duration
	switch status {
	case http.StatusOK:
		hold = endpointHold
	case http.StatusNotFound:
		hold = noEndpointHold
	default:
		return endpoint, err
	}
	now := resolver.now()
	resolver.mu.Lock()
	defer resolver.mu.Unlock()
	maps.DeleteFunc(resolver.answers, func(_ string, held endpointAnswer) bool { return !now.Before(held.until) })
	resolver.answers[providerID] = endpointAnswer{endpoint: endpoint, err: err, until: now.Add(hold)}
	return endpoint, err
}

// lookup asks the dashboard once. status is 0 when it did not answer.
func (resolver *EndpointResolver) lookup(ctx context.Context, providerID string) (endpoint AgentEndpoint, status int, err error) {
	lookupCtx, cancel := context.WithTimeout(ctx, endpointLookupTimeout)
	defer cancel()
	target := resolver.baseURL + "/api/v1/agent-endpoint/" + url.PathEscape(providerID)
	request, err := http.NewRequestWithContext(lookupCtx, http.MethodGet, target, nil)
	if err != nil {
		return AgentEndpoint{}, 0, fmt.Errorf("build agent-endpoint request: %w", err)
	}
	response, err := resolver.http.Do(request)
	if err != nil {
		return AgentEndpoint{}, 0, fmt.Errorf("call agent-endpoint discovery: %w", err)
	}
	defer response.Body.Close()
	body, err := io.ReadAll(io.LimitReader(response.Body, 4096))
	if err != nil {
		return AgentEndpoint{}, response.StatusCode, fmt.Errorf("read agent-endpoint response: %w", err)
	}
	if response.StatusCode != http.StatusOK {
		return AgentEndpoint{}, response.StatusCode, fmt.Errorf("agent-endpoint discovery for provider %s returned HTTP %d: %s", providerID, response.StatusCode, body)
	}
	var decoded struct {
		AgentEndpoint string `json:"agent_endpoint"`
		PublicKey     string `json:"public_key"`
		// Bandwidth fields are omitempty on the dashboard's side (absent
		// entirely when it has no fresh heartbeat capability data for
		// this provider), so they decode to their zero value here too --
		// see AgentEndpoint's doc comment for how that ambiguity is
		// handled downstream.
		BandwidthIngressMbps int32 `json:"bandwidth_ingress_mbps"`
		BandwidthEgressMbps  int32 `json:"bandwidth_egress_mbps"`
	}
	if err := json.Unmarshal(body, &decoded); err != nil {
		return AgentEndpoint{}, response.StatusCode, fmt.Errorf("decode agent-endpoint response: %w", err)
	}
	publicKey, err := hex.DecodeString(decoded.PublicKey)
	if err != nil || len(publicKey) != ed25519.PublicKeySize {
		return AgentEndpoint{}, response.StatusCode, fmt.Errorf("agent-endpoint discovery for provider %s returned an invalid public key", providerID)
	}
	if decoded.AgentEndpoint == "" {
		return AgentEndpoint{}, response.StatusCode, fmt.Errorf("agent-endpoint discovery for provider %s returned an empty endpoint", providerID)
	}
	dialed, err := url.Parse(decoded.AgentEndpoint)
	if err != nil || dialed.Scheme != "https" || dialed.Hostname() == "" || dialed.Port() == "" {
		return AgentEndpoint{}, response.StatusCode, fmt.Errorf("agent-endpoint discovery for provider %s returned an endpoint that is not https://host:port", providerID)
	}
	port, err := strconv.ParseUint(dialed.Port(), 10, 16)
	if err != nil || port == 0 {
		return AgentEndpoint{}, response.StatusCode, fmt.Errorf("agent-endpoint discovery for provider %s returned an invalid port", providerID)
	}
	return AgentEndpoint{
		AgentEndpoint:       decoded.AgentEndpoint,
		Host:                dialed.Hostname(),
		Port:                uint16(port),
		PublicKey:           publicKey,
		DeclaredIngressMbps: decoded.BandwidthIngressMbps,
		DeclaredEgressMbps:  decoded.BandwidthEgressMbps,
	}, response.StatusCode, nil
}
