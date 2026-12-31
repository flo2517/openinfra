package main

import (
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/openinfra/network/internal/agentmanager"
	"github.com/openinfra/network/internal/blockchainbridge"
	"github.com/openinfra/network/internal/clientaddr"
	"github.com/openinfra/network/internal/compositesig"
	"github.com/openinfra/network/internal/dashboard"
	"github.com/openinfra/network/internal/eventlog"
	"github.com/openinfra/network/internal/frontendrelease"
	"github.com/openinfra/network/internal/metering"
	"github.com/openinfra/network/internal/openstackapi"
	"github.com/openinfra/network/internal/openstackapi/cinder"
	"github.com/openinfra/network/internal/openstackapi/neutron"
	"github.com/openinfra/network/internal/orchestrator"
	"github.com/openinfra/network/internal/pki"
	"github.com/openinfra/network/internal/projects"
	"github.com/openinfra/network/internal/providerjoin"
	"github.com/openinfra/network/internal/ratelimit"
	"github.com/openinfra/network/internal/scheduler"
	"github.com/openinfra/network/internal/singleton"
	"github.com/openinfra/network/internal/userauth"
	"github.com/openinfra/network/internal/walletlogin"
	"github.com/openinfra/network/internal/wireguard"
	"github.com/openinfra/network/internal/workloadapi"
	"github.com/openinfra/network/migrations"
	agentv1 "github.com/openinfra/network/protocol/generated/go/agent/v1"
	controlplanev1 "github.com/openinfra/network/protocol/generated/go/controlplane/v1"
	"github.com/redis/go-redis/v9"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/health"
	grpc_health_v1 "google.golang.org/grpc/health/grpc_health_v1"
)

func main() {
	if err := run(); err != nil {
		slog.Error("control plane stopped", "error", err)
		os.Exit(1)
	}
}

func run() error {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	databaseURL := os.Getenv("DATABASE_URL")
	if databaseURL == "" {
		return errors.New("DATABASE_URL is required")
	}
	pool, err := pgxpool.New(ctx, databaseURL)
	if err != nil {
		return fmt.Errorf("configure PostgreSQL: %w", err)
	}
	defer pool.Close()
	pingCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if err := pool.Ping(pingCtx); err != nil {
		return fmt.Errorf("connect PostgreSQL: %w", err)
	}
	// ADR-064 §2: loops that sign from the shared bridge account, or must run
	// once per fleet, run on one replica at a time. A lone Control Plane takes
	// the locks immediately and behaves as before.
	gate, err := singleton.NewGate(pool.Config().ConnConfig, singleton.Config{})
	if err != nil {
		return fmt.Errorf("configure singleton gate: %w", err)
	}
	// Migrations run on the process context: the ping's five-second deadline must not cut one short.
	if err := migrations.Apply(ctx, pool); err != nil {
		return fmt.Errorf("migrate PostgreSQL: %w", err)
	}
	// ADR-078: the date from which collected usage is priced, unset by default.
	// Checked at every start, whether or not the collector runs, and before
	// anything is started.
	meteringEpoch, err := metering.ResolveEpoch(ctx, metering.NewPostgresRepository(pool), os.Getenv(metering.EpochSetting), time.Now())
	if err != nil {
		return err
	}
	if meteringEpoch.Set {
		slog.Info("metering epoch set: usage from that date is priced", "epoch", meteringEpoch.Start.UTC().Format(time.RFC3339))
	}
	redisURL := os.Getenv("REDIS_URL")
	if redisURL == "" {
		return errors.New("REDIS_URL is required")
	}
	redisOptions, err := redis.ParseURL(redisURL)
	if err != nil {
		return fmt.Errorf("parse Redis URL: %w", err)
	}
	if err := checkRedisAuthentication(redisOptions); err != nil {
		return err
	}
	redisClient := redis.NewClient(redisOptions)
	defer redisClient.Close()
	if err := redisClient.Ping(pingCtx).Err(); err != nil {
		return fmt.Errorf("connect Redis: %w", err)
	}

	substrateRPCURL := os.Getenv("SUBSTRATE_RPC_URL")
	if substrateRPCURL == "" {
		return errors.New("SUBSTRATE_RPC_URL is required")
	}
	chainClient, err := blockchainbridge.NewRPCClient(substrateRPCURL, &http.Client{Timeout: blockchainbridge.ChainRPCTimeout})
	if err != nil {
		return err
	}
	chainCtx, chainCancel := context.WithTimeout(ctx, 5*time.Second)
	defer chainCancel()
	genesisHash, err := chainClient.GenesisHash(chainCtx)
	if err != nil {
		return fmt.Errorf("read the chain's genesis hash: %w", err)
	}
	chainHealth, err := chainClient.Health(chainCtx)
	if err != nil {
		return fmt.Errorf("connect Substrate: %w", err)
	}
	header, err := chainClient.LatestHeader(chainCtx)
	if err != nil {
		return fmt.Errorf("read Substrate head: %w", err)
	}
	blockNumber, err := header.BlockNumber()
	if err != nil {
		return err
	}
	slog.Info("Substrate RPC connected", "block_number", blockNumber, "peers", chainHealth.Peers, "syncing", chainHealth.IsSyncing)
	signerKeyFile := os.Getenv("SUBSTRATE_SIGNER_KEY_FILE")
	if signerKeyFile == "" {
		return errors.New("SUBSTRATE_SIGNER_KEY_FILE is required")
	}
	earlierSigners, err := parseEarlierSigners(os.Getenv(earlierSignersEnv))
	if err != nil {
		return err
	}
	registrar, err := blockchainbridge.NewRegistrarFromPKCS8File(chainClient, signerKeyFile)
	if err != nil {
		return fmt.Errorf("configure Substrate registrar: %w", err)
	}
	// ADR-049 Amendment 3: the registrar's provider-join path (EnsureActive) is
	// READ-ONLY. The Control Plane neither verifies nor activates a provider: the
	// validators verify it through a governance proposal and the provider's own
	// activate() makes it Active. The former activate-on-behalf
	// convenience (an env switch) is gone with the runtime arm it relied on.

	// ADR-050 stage 1: give the event-log signer its composite Ed25519 +
	// ML-DSA-65 identity, built on the same bridge-account key, with the ML-DSA
	// seed next to the key file. Optional: if it cannot be loaded or created
	// (e.g. a read-only secret mount) the event log keeps signing with Ed25519
	// alone, which every verifier accepts until ADR-050 stage 4 -- loudly, not
	// silently.
	if err := registrar.LoadCompositeIdentity(signerKeyFile + ".mldsa"); err != nil {
		slog.Warn("event-log composite signing (ADR-050) is disabled; entries carry Ed25519 signatures only", "error", err)
	} else {
		slog.Info("event-log composite signing (ADR-050) is enabled; give witnesses this key in EVENTWITNESS_COMPOSITE_KEYS", "composite_public_key", hex.EncodeToString(registrar.CompositePublicKey()))
	}

	address := envOrDefault("CONTROL_PLANE_GRPC_ADDR", "127.0.0.1:50051")
	listener, err := net.Listen("tcp", address)
	if err != nil {
		return fmt.Errorf("listen on %s: %w", address, err)
	}
	defer listener.Close()

	// ADR-027: the Control Plane operates a single CA (§1). CA_KEY_FILE is
	// deliberately never set for provider-agent in deployments/docker-
	// compose.yml -- only control-plane mounts the same ./local/certs
	// volume ca.key already lives in, unread until now. Unset (or
	// OPENINFRA_DEV_INSECURE) keeps the pre-ADR-027 static-cert path
	// working, per the ADR §6 migration sequencing note: this is the
	// "keep it behind a flag" flag, satisfied by CA_KEY_FILE's presence
	// rather than a separate boolean, since the two are equivalent in
	// practice -- there is no meaningful "CA loaded but issuance
	// disabled" state worth a second knob.
	ca, revocationChecker, err := loadPKI(redisClient)
	if err != nil {
		return err
	}
	options, err := serverOptions(address, ca, revocationChecker)
	if err != nil {
		return err
	}
	if ca != nil {
		reconciler := pki.NewReconciler(providerjoin.NewPostgresRepository(pool), pki.NewRedisRevocationStore(redisClient), pki.DefaultReconcileInterval)
		go gate.Run(ctx, "pki.reconciler", reconciler.Run)
		slog.Info("mTLS PKI enrollment/renewal/revocation enabled (ADR-027)")
	} else {
		slog.Warn("CA_KEY_FILE not set; falling back to the pre-ADR-027 static development mTLS certificates -- see deployments/scripts/generate-dev-certs.sh")
	}
	// issue #12: authenticate SubmitWorkload/GetWorkload/StopWorkload with
	// a bearer API key and enforce a per-tenant rate limit, layered on top
	// of the mTLS transport above (BeginJoin/CompleteJoin/ReportHeartbeat
	// keep their own Ed25519 challenge auth and are untouched by this).
	userRepository := userauth.NewPostgresRepository(pool)
	rateLimit := envIntOrDefault("USER_API_RATE_LIMIT_PER_MINUTE", 120)
	limiter := ratelimit.NewRedisLimiter(redisClient, rateLimit, 60)
	interceptors := []grpc.UnaryServerInterceptor{userauth.NewUnaryInterceptor(userRepository, limiter)}
	if ca != nil {
		// ADR-027 §4: every RPC, not only the ones the TLS handshake
		// already gated -- an already-open connection's very next call
		// after revocation must be rejected too.
		interceptors = append([]grpc.UnaryServerInterceptor{pki.UnaryServerInterceptor(ca, revocationChecker, providerjoin.NewPostgresRepository(pool))}, interceptors...)
	}
	// ADR-039 §10's SubscribeEvents is this server's first streaming RPC,
	// and the unary chain above does not apply to streams: wire the same
	// two guarantees onto streams explicitly. pki.StreamServerInterceptor
	// extends ADR-027 §4's revocation guarantee to stream establishment,
	// and userauth.NewStreamInterceptor requires a Bearer API key -- with
	// an operator role (ADR-016's grant path), never a self-service
	// tenant key -- for SubscribeEvents, so a Provider Agent's mTLS
	// identity alone cannot read any subject's event history.
	streamInterceptors := []grpc.StreamServerInterceptor{userauth.NewStreamInterceptor(userRepository, limiter)}
	if ca != nil {
		streamInterceptors = append([]grpc.StreamServerInterceptor{pki.StreamServerInterceptor(ca, revocationChecker, providerjoin.NewPostgresRepository(pool))}, streamInterceptors...)
	}
	options = append(options,
		grpc.MaxRecvMsgSize(1<<20), // 1 MiB: bounds a WorkloadDefinition/image payload far above any legitimate size
		grpc.ChainUnaryInterceptor(interceptors...),
		grpc.ChainStreamInterceptor(streamInterceptors...),
	)
	server := grpc.NewServer(options...)
	workloadRepository := workloadapi.NewPostgresRepository(pool)
	// ADR-039 §11's governed toggle: the dual-write into event_log is on
	// by default (this is the actual mechanism issue #33 asks this PR to
	// deliver), but a single env var lets an operator disable it --
	// falling back to workloadRepository's pre-ADR-039, single-statement,
	// non-transactional code path (the one deliberate exception:
	// MarkLeased persists the new nullable lease_block_hash column on
	// both paths -- see SetEventLog's doc comment) -- without any code
	// change or redeploy of anything else,
	// exactly the "operated, monitored, and rolled back independently"
	// property ADR-039 §11 calls for. registrar already implements
	// eventlog.Signer (blockchainbridge/eventsigning.go): the identical
	// Ed25519 bridge-account key EnsureActive/EnsureLeaseCreated/
	// EnsureLeaseCompleted already sign every on-chain extrinsic with,
	// reused here for Control-Plane-originated event_log entries per
	// ADR-039 §3 -- no new key infrastructure.
	// eventLogRepository is always constructed (reading/exporting
	// event_log costs nothing when the table happens to be empty) so
	// SubscribeEvents (wired onto `service` below) stays exercisable even
	// when dual-write itself is disabled -- a witness can still read
	// whatever event_log history already exists even if this specific
	// Control Plane process is presently not appending to it.
	eventLogRepository := eventlog.NewPostgresRepository(pool)
	// ADR-039 §8: acks from the Control Plane's own key never gate pruning.
	eventLogRepository.SetControlPlaneKey(registrar.PublicKey())
	// Parsed as a real boolean (strconv.ParseBool: 1/t/TRUE/true/... and
	// their negatives), not compared against the literal "true": a
	// case-sensitive equality check silently DISABLED the audit log for
	// an operator who set "1" or "TRUE" -- the dangerous direction for a
	// fail-safe to err in. An unparseable value keeps the dual-write
	// enabled (the default) and logs loudly rather than guessing.
	eventLogEnabled, eventLogErr := parseEventLogEnabled(os.Getenv("EVENT_LOG_ENABLED"))
	if eventLogErr != nil {
		slog.Warn("EVENT_LOG_ENABLED is not a parsable boolean; keeping the event-log dual-write enabled", "value", os.Getenv("EVENT_LOG_ENABLED"), "error", eventLogErr)
	}
	if eventLogEnabled {
		workloadRepository.SetEventLog(eventLogRepository, registrar)
		// ADR-043 K9 trust anchor: an observer (cmd/observe) must be given
		// this key out-of-band; it is never read from the exported log file.
		// Logged once at startup so an operator or the E2E suite can compare
		// it with the signer of an exported log.
		eventSignerKey := registrar.PublicKey()
		slog.Info("event-log signer public key (K9 trust anchor for cmd/observe)", "ed25519_public_key", hex.EncodeToString(eventSignerKey[:]))
	}
	// Constructed once and shared: the gRPC ControlPlaneService server
	// (via providerjoin.Service.SetWorkloadService below) and the
	// dashboard's tenant-tier submitMyWorkload (internal/dashboard/
	// tenantviews.go) both call into this exact instance, so a
	// dashboard-submitted workload runs through the identical
	// validation/hashing/persistence path a `workloadctl submit` gRPC
	// call would.
	workloadService := workloadapi.NewService(workloadRepository)
	// A RUNNING report from the Agent is applied only once its lease is Active on chain.
	workloadService = workloadService.WithLeaseActiveChecker(registrar)
	// ADR-033 §7: the operator-configured, narrow guest-image allowlist a
	// VM workload's image URL must match -- comma-separated host/path
	// prefixes (e.g. "https://cloud-images.ubuntu.com/,https://cloud.debian.org/images/cloud/"),
	// matching this file's existing envOrDefault convention for
	// operator tunables. Deliberately defaults to empty, not a built-in
	// guess at "known-good" URLs this repository cannot actually vet on
	// an operator's behalf -- an empty/unset allowlist means every VM
	// workload submission is rejected (see Service.vmImageAllowlist's own
	// doc comment), the same fail-closed default agent-core's
	// `max_vm_workloads`/`vm_enabled` already use on the Agent side of
	// this same ADR.
	workloadService.SetVMImageAllowlist(splitNonEmpty(envOrDefault("VM_IMAGE_ALLOWLIST", "")))
	// Per-owner ceiling on non-terminal workloads (REQUESTED through
	// STOPPING). Parsed strictly: a malformed or non-positive value stops
	// startup, because silently falling back or treating 0 as unlimited
	// would weaken the quota without anyone noticing.
	maxActiveWorkloads, err := envIntStrict("TENANT_MAX_ACTIVE_WORKLOADS", workloadapi.DefaultMaxActiveWorkloadsPerOwner)
	if err != nil {
		return err
	}
	if err := workloadService.SetMaxActiveWorkloads(maxActiveWorkloads); err != nil {
		return fmt.Errorf("TENANT_MAX_ACTIVE_WORKLOADS: %w", err)
	}
	providerRepository := providerjoin.NewPostgresRepository(pool)
	service := providerjoin.NewService(providerRepository, providerjoin.NewRedisHeartbeatStore(redisClient), registrar)
	service.SetChainGenesis(genesisHash)
	service.SetJoinChain(chainClient)
	// ADR-045 Amendment 9 §1: the key in force comes from the chain at one finalized block, kept current by a sync
	// that also serves the one read a refused signature may cause.
	if err := startKeyInForceSync(ctx, pool, chainClient, service); err != nil {
		return err
	}
	service.SetWorkloadService(workloadService)
	service.SetEventExporter(eventLogRepository)
	// ADR-039 §3 / issue #339: accept Provider Agent-signed event entries.
	service.SetProviderEventSink(eventLogRepository)
	service.SetProviderHeadSource(eventLogRepository)
	// ADR-039 §5: verify each provider-signed entry's chain anchor against the
	// finalized canonical chain before storing it.
	anchorVerifier := blockchainbridge.NewChainAnchorVerifier(chainClient)
	eventLogRepository.SetChainAnchorChecker(anchorVerifier)
	// ADR-039 Amendment 4: a workload scheduled on chain by its tenant has no
	// record here, so the lease itself says which provider holds it.
	eventLogRepository.SetLeaseProviderReader(anchorVerifier)
	// ADR-013 §3: push the current active-validator allowlist to Agents on
	// every heartbeat. chainClient already implements ValidatorSource via
	// RPCClient.LatestActiveValidatorKeys; a read failure degrades to
	// an empty list inside Service, it never fails ReportHeartbeat itself.
	service.SetValidatorSource(chainClient)
	// ADR-025 §2: persist each heartbeat's signed WorkloadBandwidthUsage
	// entries once the heartbeat signature itself has verified. A store
	// failure degrades to a warning log inside Service (see
	// SetBandwidthUsageStore's doc comment), the same fail-open posture
	// SetValidatorSource above already uses -- this is telemetry, not a
	// liveness-critical path.
	service.SetBandwidthUsageStore(providerjoin.NewPostgresBandwidthUsageStore(pool))
	// ADR-028 §4: status-first reconciliation on every heartbeat, against
	// the exact same workloadService instance SetWorkloadService above
	// already shares with the dashboard's tenant-tier submitMyWorkload --
	// one Repository, one source of truth for the workloads table. A
	// reconciliation failure degrades to a warning log inside Service
	// (see SetWorkloadReconciler's doc comment), never fails the
	// heartbeat itself.
	service.SetWorkloadReconciler(workloadService)
	if ca != nil {
		// ADR-027 §2/§3: CompleteJoin issues an enrollment certificate when
		// asked (tls_public_key set), and RenewCertificate becomes callable.
		service.SetCertificateAuthority(ca)
		// For a test stack that has to see a renewal: the lifetime can only be shortened.
		leafTTL, err := pki.ParseLeafTTL(os.Getenv("OPENINFRA_LEAF_CERTIFICATE_TTL"))
		if err != nil {
			return fmt.Errorf("OPENINFRA_LEAF_CERTIFICATE_TTL: %w", err)
		}
		if leafTTL != pki.DefaultLeafTTL {
			slog.Warn("certificates are issued with a shortened lifetime", "lifetime", leafTTL)
		}
		service.SetCertificateLifetime(leafTTL)
		service.SetRenewalNonceStore(providerjoin.NewRedisRenewalNonceStore(redisClient))
	}
	// Independently drives provider_chain_registrations rows left in
	// READY/RETRY (e.g. after a Control Plane or chain restart) to
	// FINALIZED, without depending on the Agent retrying CompleteJoin.
	reconciler := providerjoin.NewReconciler(providerRepository, providerRepository, registrar, providerjoin.DefaultReconcilerConfig())
	go gate.Run(ctx, "providerjoin.reconciler", reconciler.Run)
	// Providers that joined and never became active are removed after a week, so the cap on them frees up. The
	// validators' vote on a new provider can take more than two days.
	go gate.Run(ctx, "providerjoin.never-active", func(ctx context.Context) {
		providerjoin.RunNeverActivePruning(ctx, providerRepository, time.Hour, 7*24*time.Hour)
	})
	directory := agentmanager.NewDirectory(agentmanager.NewPostgresRegistry(pool), agentmanager.NewRedisLivenessStore(redisClient))
	agentClient, err := agentmanager.NewMTLSClient(os.Getenv("AGENT_CLIENT_TLS_CERT_FILE"), os.Getenv("AGENT_CLIENT_TLS_KEY_FILE"), os.Getenv("AGENT_CLIENT_TLS_CA_FILE"))
	if err != nil {
		return fmt.Errorf("configure Provider Agent client: %w", err)
	}
	// The same development switch as the join: Agent endpoints may resolve to internal addresses
	// only on the dev stack, never on a network with real providers.
	agentClient.SetAllowInternal(strings.EqualFold(os.Getenv("OPENINFRA_DEV_ALLOW_INTERNAL_AGENT_ENDPOINTS"), "true"))
	logPortalKey(os.Getenv("AGENT_CLIENT_TLS_CERT_FILE"))
	// pallet-resource-market's on-chain Offers are published by each Agent with
	// its own key (announce_offer, ADR-049 §2 / issue #337): the Control Plane
	// has no offer writer.
	ranker := scheduler.NewRanker(scheduler.DefaultMaxReputationScore, scheduler.DefaultDefaultReputationScore)
	worker := orchestrator.NewWorker(workloadRepository, directory, registrar, agentClient, ranker)
	worker.SetReputationSource(chainClient)
	// ADR-038 §8 / issue #50: the Control-Plane-side half of the on-chain
	// scheduling rollback. OFF by default (opt-in, the WIREGUARD_INTERFACE
	// convention): SCHEDULING keeps ranking off-chain exactly as before. When
	// ON, the chain decides -- but only while pallet-scheduling's own
	// OnChainSchedulingEnabled flag is also on (read from finalized storage on
	// every decision); either flag off falls back to the ranker. An
	// unparseable value stays OFF and logs loudly: the proven path is the safe
	// side to err on.
	if raw := os.Getenv("OPENINFRA_ORCHESTRATOR_ONCHAIN_SCHEDULING_ENABLED"); raw != "" {
		parsed, parseErr := strconv.ParseBool(raw)
		switch {
		case parseErr != nil:
			slog.Warn("OPENINFRA_ORCHESTRATOR_ONCHAIN_SCHEDULING_ENABLED is not a parsable boolean; keeping off-chain scheduling", "value", raw, "error", parseErr)
		case parsed:
			worker.SetOnChainScheduler(registrar)
			workloadService.EnableGPUWorkloads()
			slog.Info("on-chain workload scheduling enabled on the Control Plane side (also requires the chain-side OnChainSchedulingEnabled flag)")
		}
	}
	// ADR-034 §7 / issue #26 security review: without this, DEPLOYING
	// dispatch never populated DeployRequest.volumes at all -- a tenant
	// could attach a volume and get 200 OK, but nothing was ever mounted
	// into any container on any real deploy (see Worker.SetVolumeAttachments'
	// and VolumeAttachments' own doc comments).
	worker.SetVolumeAttachments(cinder.NewPostgresRepository(pool))
	if err := refuseWireGuardInterface(os.Getenv("WIREGUARD_INTERFACE")); err != nil {
		return err
	}
	if interfaceName := os.Getenv("WIREGUARD_INTERFACE"); interfaceName != "" {
		firstPort := envIntOrDefault("WIREGUARD_FIRST_PORT", wireguard.DefaultFirstPort)
		lastPort := envIntOrDefault("WIREGUARD_LAST_PORT", wireguard.DefaultLastPort)
		overlay, overlayErr := wireguard.NewManager(wireguard.NewCommandBackend(interfaceName), firstPort, lastPort)
		if overlayErr != nil {
			return fmt.Errorf("configure WireGuard overlay: %w", overlayErr)
		}
		// Every DEPLOYING workload gets an overlay peer attached once this is
		// set (see Worker.SetOverlay), so the ranker's bandwidth fit-scoring
		// and the capacity ledger both need to account for the same overhead
		// every one of those workloads will actually pay -- otherwise a
		// candidate ranked (or admitted) as "fits" at scheduling time can
		// under-deliver once its traffic is encapsulated. SetOverlay flips
		// both itself; there is no separate ranker call to make here.
		worker.SetOverlay(overlay)
		workloadService.RequireOverlay()
		slog.Info("WireGuard workload overlay enabled", "interface", interfaceName, "first_port", firstPort, "last_port", lastPort)
	}
	// ADR-035 §3 / issue #170: without this, DEPLOYING dispatch never
	// populates DeployRequest.security_context at all -- a tenant could
	// attach a security group to a port and get 200 OK, but the Agent
	// would never install any nftables enforcement for it on any real
	// deploy, the exact "wired but never actually reaches the Agent" gap
	// issue #26's security review already found (and fixed) for Cinder
	// volumes (see the worker.SetVolumeAttachments call above).
	worker.SetSecurityGroupResolver(neutron.NewPostgresPortSecurityResolver(neutron.NewPostgresPortRepository(pool), neutron.NewPostgresSecurityGroupRepository(pool)))
	go worker.Run(ctx)
	// ADR-038 §2 / issue #50: give back the on-chain capacity of workloads
	// that no longer run. Runs whether or not the on-chain scheduling flag is
	// on: a lease scheduled before the flag was turned off must still be
	// released.
	go orchestrator.NewKeepDataStopper(workloadRepository, directory, agentClient).Run(ctx)
	// The janitor signs from the bridge account, so it is a singleton loop
	// (ADR-064 §2): only the replica that holds the gate sweeps.
	go gate.Run(ctx, "orchestrator.lease-janitor", orchestrator.NewLeaseJanitor(workloadRepository, registrar, orchestrator.DefaultJanitorInterval).Run)
	// Issue #147 / ADR-078: periodic usage collection. Off by default: when
	// OPENINFRA_METERING_COLLECTOR_ENABLED is not true, nothing polls Agents
	// for metering evidence. Even when on, without a metering epoch the
	// collected counters are recorded and priced at zero.
	if raw := os.Getenv("OPENINFRA_METERING_COLLECTOR_ENABLED"); raw != "" {
		enabled, parseErr := strconv.ParseBool(raw)
		if parseErr != nil {
			slog.Warn("OPENINFRA_METERING_COLLECTOR_ENABLED is not a parsable boolean; keeping metering collection off", "value", raw, "error", parseErr)
		} else if enabled {
			collectorInterval := time.Duration(envIntOrDefault("OPENINFRA_METERING_COLLECTOR_INTERVAL_SECONDS", int(metering.DefaultCollectorInterval/time.Second))) * time.Second
			providerLookup := agentmanager.NewPostgresRegistry(pool)
			// When a workload ran is read from entries signed with the present key or an earlier one.
			meteringRepository := metering.NewPostgresRepository(pool).WithLifecycleSigners(append(earlierSigners, registrar.PublicKey())...)
			fetchUsage := func(ctx context.Context, providerID, workloadID string) (*agentv1.GetUsageSummaryResponse, error) {
				provider, err := providerLookup.GetProvider(ctx, providerID)
				if err != nil {
					return nil, err
				}
				return agentClient.FetchUsageSummary(ctx, provider, workloadID)
			}
			// An Agent's statement names the chain its lease is on (ADR-029 Amendment 3).
			meteringService := metering.NewService(meteringRepository).WithGenesis(genesisHash).WithEpoch(meteringEpoch).WithEpochStore(meteringRepository)
			go metering.NewCollector(meteringRepository, fetchUsage, meteringService, collectorInterval).Run(ctx)
			slog.Info("metering usage collector enabled (evidence is recorded; the metering epoch decides pricing)", "interval", collectorInterval, "earlier_event_log_keys", len(earlierSigners))
		}
	}
	controlplanev1.RegisterControlPlaneServiceServer(server, service)
	healthServer := health.NewServer()
	healthServer.SetServingStatus("", grpc_health_v1.HealthCheckResponse_SERVING)
	healthServer.SetServingStatus("openinfra.controlplane.v1.ControlPlaneService", grpc_health_v1.HealthCheckResponse_SERVING)
	grpc_health_v1.RegisterHealthServer(server, healthServer)
	httpAddress := envOrDefault("CONTROL_PLANE_HTTP_ADDR", "127.0.0.1:8080")
	httpListener, err := safeHTTPListener(httpAddress)
	if err != nil {
		return err
	}
	defer httpListener.Close()
	// ADR-014: wallet-based dashboard login. authLimiter is deliberately
	// tighter and separate from the gRPC user API's limiter above -- these
	// endpoints are unauthenticated by definition and each does real work
	// (a Postgres write, or a signature verification) per request.
	walletService := walletlogin.NewService(walletlogin.NewPostgresRepository(pool), userRepository)
	authRateLimit := envIntOrDefault("DASHBOARD_AUTH_RATE_LIMIT_PER_MINUTE", 10)
	authLimiter := ratelimit.NewRedisLimiter(redisClient, authRateLimit, 60)
	// ADR-037 §4: the static cross-origin allowlist for credentialed
	// dashboard requests -- the canonical DNSLink origin and the
	// self-hosted kubo gateway origin, nothing else. Empty by default
	// (comma-separated, e.g. "https://dashboard.example.org,https://
	// gateway.example.org") -- a deployment that never sets this behaves
	// exactly as before ADR-037 (same-origin only), the smallest possible
	// change for the existing single-origin dev/Compose stack.
	var allowedOrigins []string
	if raw := os.Getenv("DASHBOARD_ALLOWED_LOGIN_ORIGINS"); raw != "" {
		for _, origin := range strings.Split(raw, ",") {
			if trimmed := strings.TrimSpace(origin); trimmed != "" {
				allowedOrigins = append(allowedOrigins, trimmed)
			}
		}
	}
	// ADR-037 / internal security review finding: the fixed trust anchor
	// GET /.well-known/openinfra-frontend and the CORS allowlist verify
	// every release against before trusting it -- see
	// loadFrontendReleaseTrustedKey's own doc comment for what an unset
	// FRONTEND_RELEASE_PUBLIC_KEY means.
	frontendReleaseTrustedKey, err := loadFrontendReleaseTrustedKey()
	if err != nil {
		return err
	}
	releaseRepository := frontendrelease.NewPostgresRepository(pool)
	if len(frontendReleaseTrustedKey) == ed25519.PublicKeySize {
		// Defense in depth (frontendrelease.PostgresRepository.Publish's own
		// doc comment): this process has no write path to frontend_releases
		// today (cmd/frontendrelease is the only Publish caller), but wiring
		// this now means one never accidentally exists unverified later.
		releaseRepository = releaseRepository.WithTrustedPublicKey(frontendReleaseTrustedKey)
	}
	frontendReleaseCompositeKey, err := loadFrontendReleaseCompositeKey(frontendReleaseTrustedKey)
	if err != nil {
		return err
	}
	if len(frontendReleaseCompositeKey) > 0 {
		releaseRepository = releaseRepository.WithTrustedCompositePublicKey(frontendReleaseCompositeKey)
	}
	trustedProxies, err := clientaddr.Parse(os.Getenv("OPENINFRA_TRUSTED_PROXIES"))
	if err != nil {
		slog.Error("OPENINFRA_TRUSTED_PROXIES is invalid", "error", err)
		os.Exit(1)
	}
	// Per-source limits on provider joins read the caller address through the same trusted proxies.
	// Private agent endpoints are refused unless the dev stack explicitly allows them.
	service.SetTrustedProxies(trustedProxies)
	allowInternalAgentEndpoints := strings.EqualFold(os.Getenv("OPENINFRA_DEV_ALLOW_INTERNAL_AGENT_ENDPOINTS"), "true")
	service.SetAllowInternalAgentEndpoints(allowInternalAgentEndpoints)
	if allowInternalAgentEndpoints {
		slog.Warn("OPENINFRA_DEV_ALLOW_INTERNAL_AGENT_ENDPOINTS is true: providers may join with private or loopback agent endpoints. Development only; never set this on a network with real providers.")
	}
	// The public overview has its own budget, sized so that a console that
	// refreshes every few seconds, and a few such consoles behind one address,
	// stay within it. Cached pages cost nothing against it.
	overviewRateLimit := envIntOrDefault("DASHBOARD_OVERVIEW_RATE_LIMIT_PER_MINUTE", 120)
	overviewLimiter := ratelimit.NewRedisLimiter(redisClient, overviewRateLimit, 60)
	dashboardServer := dashboard.New(pool, redisClient, chainClient, walletService, userRepository, authLimiter, workloadService).
		WithUserLimiter(limiter).
		WithOverviewLimiter(overviewLimiter).
		WithTrustedProxies(trustedProxies).
		WithMetering(metering.NewPostgresRepository(pool).WithLifecycleSigners(append(earlierSigners, registrar.PublicKey())...)).
		WithAllowedOrigins(allowedOrigins).
		WithFrontendReleases(releaseRepository).
		WithFrontendReleaseTrustKey(frontendReleaseTrustedKey).
		WithFrontendReleaseCompositeTrustKey(frontendReleaseCompositeKey)
	httpServer := &http.Server{
		Handler:           dashboardServer.Handler(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      10 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    16 << 10,
	}

	// ADR-031 §2: a third HTTP surface, OpenStack-shaped REST/JSON, on
	// its own listener -- issue #23's Keystone token bridge today,
	// #24/#25/#26's Nova/Neutron/Glance/Cinder route groups extending the
	// same internal/openstackapi.Server.Handler() in their own PRs.
	// A separate listener (not merged into httpServer above), because
	// the ADR is explicit this is its own wire surface and a JSON-only
	// API has no business sharing internal/dashboard's HTML-serving
	// CSP/asset routes.
	openstackAPIAddress := envOrDefault("OPENSTACK_API_HTTP_ADDR", "127.0.0.1:8087")
	openstackAPIListener, err := loopbackHTTPListener(openstackAPIAddress, "OPENINFRA_DEV_OPENSTACK_API_INSECURE",
		"OpenStack API surface must bind to loopback; local Compose may explicitly set OPENINFRA_DEV_OPENSTACK_API_INSECURE=true")
	if err != nil {
		return err
	}
	defer openstackAPIListener.Close()
	openstackAPIBaseURL := envOrDefault("OPENSTACK_API_BASE_URL", "http://"+openstackAPIAddress)
	openstackTokenRateLimit := envIntOrDefault("OPENSTACK_TOKEN_RATE_LIMIT_PER_MINUTE", 30)
	openstackTokenLimiter := ratelimit.NewRedisLimiter(redisClient, openstackTokenRateLimit, 60)
	openstackAPIServer := &http.Server{
		Handler:           openstackapi.New(pool, userRepository, projects.NewPostgresRepository(pool), workloadService, workloadRepository, directory, agentClient, openstackAPIBaseURL, openstackTokenLimiter, limiter).WithTrustedProxies(trustedProxies).Handler(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      10 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    16 << 10,
	}

	serveError := make(chan error, 3)
	go func() {
		slog.Info("Control Plane gRPC listening", "address", address)
		serveError <- server.Serve(listener)
	}()
	go func() {
		slog.Info("Control Plane dashboard listening", "address", httpAddress)
		serveError <- httpServer.Serve(httpListener)
	}()
	go func() {
		slog.Info("Control Plane OpenStack API listening", "address", openstackAPIAddress)
		serveError <- openstackAPIServer.Serve(openstackAPIListener)
	}()

	select {
	case <-ctx.Done():
		healthServer.SetServingStatus("", grpc_health_v1.HealthCheckResponse_NOT_SERVING)
		healthServer.SetServingStatus("openinfra.controlplane.v1.ControlPlaneService", grpc_health_v1.HealthCheckResponse_NOT_SERVING)
		server.GracefulStop()
		shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer shutdownCancel()
		if err := httpServer.Shutdown(shutdownCtx); err != nil {
			return fmt.Errorf("shutdown dashboard: %w", err)
		}
		if err := openstackAPIServer.Shutdown(shutdownCtx); err != nil {
			return fmt.Errorf("shutdown OpenStack API: %w", err)
		}
		return nil
	case err := <-serveError:
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return fmt.Errorf("serve gRPC: %w", err)
	}
}

func safeHTTPListener(address string) (net.Listener, error) {
	return loopbackHTTPListener(address, "OPENINFRA_DEV_DASHBOARD_INSECURE",
		"dashboard without authentication must bind to loopback; local Compose may explicitly set OPENINFRA_DEV_DASHBOARD_INSECURE=true")
}

// checkRedisAuthentication refuses a Redis reached over a network without a
// password. Loopback and Unix sockets stay on this machine, and local Compose
// sets its own flag, as it does for the listeners below.
func checkRedisAuthentication(options *redis.Options) error {
	if options.Password != "" || options.Network == "unix" ||
		strings.EqualFold(os.Getenv("OPENINFRA_DEV_REDIS_INSECURE"), "true") {
		return nil
	}
	host, _, err := net.SplitHostPort(options.Addr)
	if err != nil {
		return fmt.Errorf("parse Redis address: %w", err)
	}
	if ip := net.ParseIP(host); strings.EqualFold(host, "localhost") || (ip != nil && ip.IsLoopback()) {
		return nil
	}
	return errors.New("REDIS_URL must carry a password unless Redis is on loopback; local Compose may explicitly set OPENINFRA_DEV_REDIS_INSECURE=true")
}

// loopbackHTTPListener is safeHTTPListener's general form, reused by
// internal/openstackapi's listener (below) so a second unauthenticated-
// by-default HTTP surface gets the exact same loopback-by-default
// posture with its own dedicated escape-hatch env var, rather than
// silently reusing the dashboard's flag (which would let one insecure
// flag quietly widen two different surfaces at once) or duplicating this
// function's logic a second time.
func loopbackHTTPListener(address, insecureEnvVar, insecureMessage string) (net.Listener, error) {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return nil, fmt.Errorf("parse listen address: %w", err)
	}
	ip := net.ParseIP(host)
	if (ip == nil || !ip.IsLoopback()) && !strings.EqualFold(os.Getenv(insecureEnvVar), "true") {
		return nil, errors.New(insecureMessage)
	}
	listener, err := net.Listen("tcp", address)
	if err != nil {
		return nil, fmt.Errorf("listen on %s: %w", address, err)
	}
	return listener, nil
}

// loadPKI reads ADR-027's Control-Plane-operated CA (see the run() call
// site's doc comment on why CA_KEY_FILE's presence is the flag) and
// builds the Redis-backed revocation checker it needs. Returns (nil, nil,
// nil) -- not an error -- when CA_KEY_FILE is unset, so run() falls back
// to the pre-ADR-027 static-cert path unaffected.
func loadPKI(redisClient *redis.Client) (*pki.CA, *pki.RedisRevocationStore, error) {
	if strings.EqualFold(os.Getenv("OPENINFRA_DEV_INSECURE"), "true") {
		return nil, nil, nil
	}
	caKeyFile := os.Getenv("CA_KEY_FILE")
	if caKeyFile == "" {
		return nil, nil, nil
	}
	caCertPEM, err := os.ReadFile(os.Getenv("TLS_CLIENT_CA_FILE"))
	if err != nil {
		return nil, nil, fmt.Errorf("read CA certificate: %w", err)
	}
	caKeyPEM, err := os.ReadFile(caKeyFile)
	if err != nil {
		return nil, nil, fmt.Errorf("read CA private key: %w", err)
	}
	ca, err := pki.LoadCA(caCertPEM, caKeyPEM)
	if err != nil {
		return nil, nil, fmt.Errorf("load CA: %w", err)
	}
	return ca, pki.NewRedisRevocationStore(redisClient), nil
}

func serverOptions(address string, ca *pki.CA, revocation pki.RevocationChecker) ([]grpc.ServerOption, error) {
	if strings.EqualFold(os.Getenv("OPENINFRA_DEV_INSECURE"), "true") {
		host, _, err := net.SplitHostPort(address)
		if err != nil {
			return nil, fmt.Errorf("parse listen address: %w", err)
		}
		ip := net.ParseIP(host)
		if ip == nil || !ip.IsLoopback() {
			return nil, errors.New("insecure development mode requires a loopback address")
		}
		return nil, nil
	}

	certificate, err := tls.LoadX509KeyPair(os.Getenv("TLS_CERT_FILE"), os.Getenv("TLS_KEY_FILE"))
	if err != nil {
		return nil, fmt.Errorf("load server TLS identity: %w", err)
	}

	if ca != nil {
		// ADR-027 §2: the dual trust basis (CA chain, or a bootstrap
		// self-signed certificate scoped to BeginJoin/CompleteJoin by
		// pki.UnaryServerInterceptor, wired in by run()) replaces the
		// single fixed CA-chain-or-reject check below.
		return []grpc.ServerOption{grpc.Creds(credentials.NewTLS(pki.ServerTLSConfig(certificate, ca, revocation)))}, nil
	}

	clientCA, err := os.ReadFile(os.Getenv("TLS_CLIENT_CA_FILE"))
	if err != nil {
		return nil, fmt.Errorf("read client CA: %w", err)
	}
	configuration, err := fallbackServerTLSConfig(certificate, clientCA)
	if err != nil {
		return nil, err
	}
	return []grpc.ServerOption{grpc.Creds(credentials.NewTLS(configuration))}, nil
}

// fallbackServerTLSConfig builds the *tls.Config for the Control Plane's
// gRPC listener in the single-fixed-CA mode the Control Plane runs when no
// CA is configured (no pki.CA, so no ADR-027 §2 dual trust basis): client
// certificates must chain to TLS_CLIENT_CA_FILE's pool, full stop.
//
// VerifyConnection: pki.RequireEd25519Leaf closes the ADR-048 §1/§2 gap
// the owner review of PR #258 flagged on this config: RequireAndVerifyClientCert
// plus ClientCAs verifies the client's certificate *chain* but nothing about
// its leaf *key type*, so a client presenting a self-signed-or-CA-issued
// P-256 (or RSA) certificate chaining to this pool would complete the
// handshake and Go would verify its NIST-curve CertificateVerify -- exactly
// the "accepts or verifies" ADR-048 §1 prohibits. The same callback on
// pki.ServerTLSConfig covers the dual-trust-basis mode; the AST scan in
// internal/pki/adr048_test.go (TestEveryClientAuthTLSConfigEnforcesEd25519Leaf)
// keeps every future server literal wired this way.
func fallbackServerTLSConfig(serverCert tls.Certificate, clientCAPEM []byte) (*tls.Config, error) {
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(clientCAPEM) {
		return nil, errors.New("client CA contains no certificate")
	}
	return &tls.Config{
		MinVersion:       tls.VersionTLS13,
		Certificates:     []tls.Certificate{serverCert},
		ClientAuth:       tls.RequireAndVerifyClientCert,
		ClientCAs:        pool,
		CurvePreferences: pki.CurvePreferences(),
		VerifyConnection: pki.RequireEd25519Leaf,
	}, nil
}

func envOrDefault(name, fallback string) string {
	if value := os.Getenv(name); value != "" {
		return value
	}
	return fallback
}

// frontendReleasePublicKeyEnv names the fixed, deploy-configured Ed25519
// public key this process trusts as ADR-037's release-signing key --
// hex-encoded, matching cmd/frontendrelease/main.go's own loadPublicKey
// file format, just sourced from an env var here rather than a path
// (this file's TLS_CERT_FILE/TLS_CLIENT_CA_FILE/CA_KEY_FILE above are all
// os.Getenv-direct, no-default trust-anchor config for exactly this
// reason: there is no safe fallback value for a trust anchor). This is
// the fix for the internal security review's finding that nothing on the
// runtime read path ever verified a release against a real key: unset
// (the default, e.g. every pre-existing local dev/Compose deployment)
// leaves dashboard.Server.releaseTrustedKey nil, which
// wellKnownFrontend/corsAllowlist treat as "trust nothing" -- the whole
// content-addressed-frontend trust root stays inert rather than ever
// silently trusting an unverified release.
const frontendReleasePublicKeyEnv = "FRONTEND_RELEASE_PUBLIC_KEY"

// loadFrontendReleaseTrustedKey reads and hex-decodes
// frontendReleasePublicKeyEnv, if set. A malformed (wrong length,
// non-hex) value fails startup outright -- the same "don't silently
// misconfigure a trust anchor" posture as safeHTTPListener's insecure-bind
// guard below, rather than logging a warning and continuing with no
// verification. An unset value returns (nil, nil): the caller wires that
// nil straight into dashboard.Server, which already treats a nil/wrong-
// length key as "verify nothing, trust nothing."
func loadFrontendReleaseTrustedKey() (ed25519.PublicKey, error) {
	raw := strings.TrimSpace(os.Getenv(frontendReleasePublicKeyEnv))
	if raw == "" {
		return nil, nil
	}
	decoded, err := hex.DecodeString(raw)
	if err != nil || len(decoded) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("%s must be a %d-byte hex-encoded Ed25519 public key", frontendReleasePublicKeyEnv, ed25519.PublicKeySize)
	}
	return ed25519.PublicKey(decoded), nil
}

// frontendReleaseCompositePublicKeyEnv optionally adds the ADR-050 composite
// (Ed25519 + ML-DSA-65) release-signing public key, hex-encoded. When set,
// every frontend release must carry a composite signature under it, on top of
// the Ed25519 one; when unset, behaviour is unchanged.
const frontendReleaseCompositePublicKeyEnv = "FRONTEND_RELEASE_COMPOSITE_PUBLIC_KEY"

// loadFrontendReleaseCompositeKey reads frontendReleaseCompositePublicKeyEnv.
// A malformed value, one that is not an ML-DSA-65 composite key, one whose
// Ed25519 half is not FRONTEND_RELEASE_PUBLIC_KEY, or one set without that
// Ed25519 key, fails startup: a trust anchor is never silently misconfigured.
// Unset returns (nil, nil).
func loadFrontendReleaseCompositeKey(ed25519Key ed25519.PublicKey) ([]byte, error) {
	raw := strings.TrimSpace(os.Getenv(frontendReleaseCompositePublicKeyEnv))
	if raw == "" {
		return nil, nil
	}
	if len(ed25519Key) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("%s requires %s to be set", frontendReleaseCompositePublicKeyEnv, frontendReleasePublicKeyEnv)
	}
	decoded, err := hex.DecodeString(raw)
	if err != nil {
		return nil, fmt.Errorf("%s must be hex-encoded", frontendReleaseCompositePublicKeyEnv)
	}
	if ps, err := compositesig.ParamSetOfPublicKey(decoded); err != nil || ps != compositesig.Composite65 {
		return nil, fmt.Errorf("%s must be an ML-DSA-65 composite public key", frontendReleaseCompositePublicKeyEnv)
	}
	if string(decoded[:ed25519.PublicKeySize]) != string(ed25519Key) {
		return nil, fmt.Errorf("%s must be built on the %s key", frontendReleaseCompositePublicKeyEnv, frontendReleasePublicKeyEnv)
	}
	return decoded, nil
}

// splitNonEmpty splits a comma-separated operator-supplied list (e.g.
// VM_IMAGE_ALLOWLIST), trims whitespace around each entry, and drops empty
// entries (a leading/trailing/doubled comma must not silently become an
// empty-string allowlist entry that then matches nothing forever, nor -- if
// a caller ever treated empty specially -- something unintended). An empty
// or unset input yields an empty (fail-closed) slice, not a slice
// containing one empty string.
func splitNonEmpty(csv string) []string {
	if csv == "" {
		return nil
	}
	parts := strings.Split(csv, ",")
	result := make([]string, 0, len(parts))
	for _, part := range parts {
		trimmed := strings.TrimSpace(part)
		if trimmed != "" {
			result = append(result, trimmed)
		}
	}
	return result
}

// envIntStrict is envIntOrDefault for a setting where a malformed value must
// stop startup rather than fall back: an unset variable returns fallback,
// and anything set must parse as an integer.
func envIntStrict(name string, fallback int) (int, error) {
	value, ok := os.LookupEnv(name)
	if !ok || value == "" {
		return fallback, nil
	}
	parsed, err := strconv.Atoi(value)
	if err != nil {
		return 0, fmt.Errorf("%s must be an integer, got %q", name, value)
	}
	return parsed, nil
}

func envIntOrDefault(name string, fallback int) int {
	value := os.Getenv(name)
	if value == "" {
		return fallback
	}
	parsed, err := strconv.Atoi(value)
	if err != nil {
		slog.Warn("invalid integer environment value; using default", "name", name, "error", err)
		return fallback
	}
	return parsed
}

// logPortalKey prints the public key Agent operators pin to accept this Portal
// (ADR-027 Amendment 1). It never stops the start-up: the same file was just
// loaded as a working client identity.
func logPortalKey(certificateFile string) {
	certificate, err := os.ReadFile(certificateFile)
	if err != nil {
		slog.Warn("cannot read the Agent client certificate to report the Portal key", "error", err)
		return
	}
	key, err := pki.PortalKey(certificate)
	if err != nil {
		slog.Warn("cannot derive the Portal key Agents pin", "error", err)
		return
	}
	slog.Info("Agents accept this Portal once they list its key in control_plane.portal_keys", "portal_key", key)
}

// parseEventLogEnabled reads the EVENT_LOG_ENABLED toggle. An unset value
// keeps the dual-write on. strconv.ParseBool accepts 1/t/TRUE/true and their
// negatives; an unparseable value keeps the dual-write on and returns the
// parse error so the caller logs it. The toggle is fail-safe toward the
// audit log: a typo never silently turns it off.
func parseEventLogEnabled(raw string) (bool, error) {
	if raw == "" {
		return true, nil
	}
	parsed, err := strconv.ParseBool(raw)
	if err != nil {
		return true, err
	}
	return parsed, nil
}

// refuseWireGuardInterface refuses WIREGUARD_INTERFACE at startup. The overlay cannot add a peer
// today (the peer key is not in the form wg accepts), and it puts one interface key on the Control
// Plane's host. The P2P mesh (ADR-065) replaces it. Nothing that works today is lost, since no peer
// can be added.
func refuseWireGuardInterface(value string) error {
	if value == "" {
		return nil
	}
	return errors.New("WIREGUARD_INTERFACE is refused: the WireGuard overlay cannot add a peer today; the P2P mesh (ADR-065) replaces it. Unset WIREGUARD_INTERFACE")
}
