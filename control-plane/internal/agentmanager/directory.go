package agentmanager

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/openinfra/network/internal/keyinforce"
	controlplanev1 "github.com/openinfra/network/protocol/generated/go/controlplane/v1"
	sharedv1 "github.com/openinfra/network/protocol/generated/go/shared/v1"
	"github.com/redis/go-redis/v9"
	"google.golang.org/protobuf/proto"
)

const heartbeatKeyPrefix = "openinfra:heartbeat:"

var ErrHeartbeatNotFresh = errors.New("provider heartbeat is not fresh")

type RegisteredProvider struct {
	ProviderID string
	// Account is the provider's account; its SHA-256 is ProviderID.
	Account []byte
	// PublicKey is the key in force (ADR-045 Amendment 9 §1), the one key the Agent may connect with.
	PublicKey       []byte
	ProtocolVersion string
	AgentVersion    string
	AgentEndpoint   string
}

type ProviderRegistry interface {
	ListActive(context.Context) ([]RegisteredProvider, error)
}

// ProviderLookup resolves a single provider_id to its RegisteredProvider
// -- narrower than ProviderRegistry.ListActive, and deliberately not
// filtered to ACTIVE-only status the way ListActive is: Cinder's
// delete-volume dispatch (ADR-034 §6, internal/openstackapi/cinder's
// VolumeDispatcher) already knows exactly which provider it needs to
// reach, and a provider that has gone quiet (not currently ACTIVE) is
// still the right one to attempt to reach for a pending deletion, not a
// reason to treat the provider as unknown.
type ProviderLookup interface {
	GetProvider(ctx context.Context, providerID string) (RegisteredProvider, error)
}

// ErrProviderNotFound is ProviderLookup.GetProvider's failure for an
// unknown provider_id.
var ErrProviderNotFound = errors.New("provider not found")

type LivenessStore interface {
	HeartbeatPayload(context.Context, string) ([]byte, error)
}

type Directory struct {
	registry ProviderRegistry
	liveness LivenessStore
}

type SchedulableProvider struct {
	RegisteredProvider
	Capabilities *sharedv1.ResourceCapability
}

func NewDirectory(registry ProviderRegistry, liveness LivenessStore) *Directory {
	return &Directory{registry: registry, liveness: liveness}
}

// ListSchedulable returns only durably registered ACTIVE providers whose
// authenticated Redis heartbeat is still inside its TTL.
func (d *Directory) ListSchedulable(ctx context.Context) ([]*sharedv1.NodeIdentity, error) {
	detailed, err := d.ListSchedulableProviders(ctx)
	if err != nil {
		return nil, err
	}
	available := make([]*sharedv1.NodeIdentity, 0, len(detailed))
	for _, provider := range detailed {
		available = append(available, &sharedv1.NodeIdentity{NodeId: provider.ProviderID, ProtocolVersion: provider.ProtocolVersion, AgentVersion: provider.AgentVersion, Capabilities: provider.Capabilities, Status: sharedv1.NodeStatus_NODE_STATUS_ACTIVE})
	}
	return available, nil
}

func (d *Directory) ListSchedulableProviders(ctx context.Context) ([]SchedulableProvider, error) {
	providers, err := d.registry.ListActive(ctx)
	if err != nil {
		return nil, fmt.Errorf("list registered providers: %w", err)
	}
	available := make([]SchedulableProvider, 0, len(providers))
	for _, provider := range providers {
		payloadBytes, err := d.liveness.HeartbeatPayload(ctx, provider.ProviderID)
		if errors.Is(err, ErrHeartbeatNotFresh) {
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("read heartbeat for %s: %w", provider.ProviderID, err)
		}
		var payload controlplanev1.HeartbeatSigningPayload
		if err := proto.Unmarshal(payloadBytes, &payload); err != nil {
			return nil, fmt.Errorf("decode heartbeat for %s: %w", provider.ProviderID, err)
		}
		if payload.ProviderId != provider.ProviderID || payload.Capabilities == nil {
			return nil, fmt.Errorf("heartbeat identity mismatch for %s", provider.ProviderID)
		}
		available = append(available, SchedulableProvider{RegisteredProvider: provider, Capabilities: payload.Capabilities})
	}
	return available, nil
}

type PostgresRegistry struct{ pool *pgxpool.Pool }

func NewPostgresRegistry(pool *pgxpool.Pool) *PostgresRegistry { return &PostgresRegistry{pool: pool} }

// GetProvider implements ProviderLookup, unfiltered by status (see that
// interface's doc comment for why).
func (r *PostgresRegistry) GetProvider(ctx context.Context, providerID string) (RegisteredProvider, error) {
	var provider RegisteredProvider
	var rotated, pending, unknown bool
	var checkedAt *time.Time
	err := r.pool.QueryRow(ctx, `SELECT provider_id, public_key, COALESCE(present_public_key, public_key), (present_public_key IS NOT NULL AND present_public_key <> public_key), composite_key_pending, key_in_force_unknown, key_checked_at, protocol_version, agent_version, COALESCE(agent_endpoint, '') FROM providers WHERE provider_id = $1`, providerID).
		Scan(&provider.ProviderID, &provider.Account, &provider.PublicKey, &rotated, &pending, &unknown, &checkedAt, &provider.ProtocolVersion, &provider.AgentVersion, &provider.AgentEndpoint)
	if errors.Is(err, pgx.ErrNoRows) {
		return RegisteredProvider{}, ErrProviderNotFound
	}
	if err != nil {
		return RegisteredProvider{}, err
	}
	if err := keyinforce.CheckInForce(rotated, pending, unknown, checkedAt, keyinforce.MaxAge(), time.Now()); err != nil {
		return RegisteredProvider{}, err
	}
	return provider, nil
}

func (r *PostgresRegistry) ListActive(ctx context.Context) ([]RegisteredProvider, error) {
	rows, err := r.pool.Query(ctx, `SELECT provider_id, public_key, COALESCE(present_public_key, public_key), key_checked_at, protocol_version, agent_version, COALESCE(agent_endpoint, '') FROM providers WHERE status = $1 AND composite_key_pending = false AND key_in_force_unknown = false AND NOT (present_public_key IS NOT NULL AND present_public_key <> public_key) ORDER BY provider_id`, int16(sharedv1.NodeStatus_NODE_STATUS_ACTIVE))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var providers []RegisteredProvider
	for rows.Next() {
		var provider RegisteredProvider
		var checkedAt *time.Time
		if err := rows.Scan(&provider.ProviderID, &provider.Account, &provider.PublicKey, &checkedAt, &provider.ProtocolVersion, &provider.AgentVersion, &provider.AgentEndpoint); err != nil {
			return nil, err
		}
		// A stale read is not listed: the Agent is not connected with a key the Control Plane has not read lately.
		if err := keyinforce.CheckInForce(false, false, false, checkedAt, keyinforce.MaxAge(), time.Now()); err != nil {
			continue
		}
		providers = append(providers, provider)
	}
	return providers, rows.Err()
}

type RedisLivenessStore struct{ client redis.UniversalClient }

func NewRedisLivenessStore(client redis.UniversalClient) *RedisLivenessStore {
	return &RedisLivenessStore{client: client}
}

func (s *RedisLivenessStore) HeartbeatPayload(ctx context.Context, providerID string) ([]byte, error) {
	payload, err := s.client.HGet(ctx, heartbeatKeyPrefix+providerID, "payload").Bytes()
	if errors.Is(err, redis.Nil) {
		return nil, ErrHeartbeatNotFresh
	}
	return payload, err
}
