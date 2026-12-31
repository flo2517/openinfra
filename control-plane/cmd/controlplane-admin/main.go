// Command controlplane-admin is operator tooling for privileged actions
// that need the Control Plane's own credentials rather than an ordinary
// user's or validator's:
//
//   - User/API-key management (issue #12): there is deliberately no
//     self-service user registration RPC (that would be a much larger
//     surface -- verification, abuse prevention -- out of scope for a
//     tenancy MVP), so creating a user and issuing their first API key is
//     a local/offline Postgres operation. The raw API key is printed
//     exactly once, to stdout, and never persisted anywhere (only its
//     SHA-256 hash lives in Postgres) -- copy it immediately; there is no
//     way to recover it later, only to revoke it and issue a new one.
//   - grant-role (ADR-016 §4, issue #76): the only way a user becomes a
//     dashboard operator (or is demoted back to tenant). Same trust
//     boundary as create-user/issue-key -- there is no self-service way
//     for a user to grant themselves elevated dashboard access.
//   - resolve-dispute (ADR-013 slice 5, issue #78): DEV TOOL. A dispute is
//     ruled by a governance proposal (ADR-049 §5): with the dev validators'
//     keys it proposes pallet-network-validator's resolve_dispute, votes,
//     waits out the timelock and executes. This is why it lives here and not
//     in cmd/networkvalidator. Refuses any chain that is not a dev spec.
//   - revoke-provider (ADR-027 §4, issue #13): the only way a provider's
//     status becomes REVOKED -- immediate scheduling exclusion (the
//     existing providers.status = ACTIVE scheduling filter, no new
//     mechanism) plus, within one internal/pki.Reconciler sweep interval,
//     rejected mTLS connectivity. Same break-glass trust boundary as
//     grant-role: there is no self-service or automated way for a
//     provider to be revoked or to un-revoke itself.
//   - fund-account (local dev bootstrap only): a freshly generated
//     Network Validator signing key (or a dev provider account) starts
//     at zero balance and cannot satisfy register_validator's stake
//     reservation (or a dev provider's bond) without first receiving a
//     transfer from one of the accounts endowed at genesis
//     (blockchain/node/src/chain_spec.rs): the Control Plane's own
//     bridge account and, since issue #312, the dedicated funder
//     account. The dev funding scripts
//     (deployments/scripts/bootstrap-network-validators.sh and
//     fund-dev-providers.sh) run this with SUBSTRATE_SIGNER_KEY_FILE set
//     to the funder key -- never the bridge key, whose submissions
//     belong to the Control Plane alone (#312's nonce contention). Never
//     by cmd/networkvalidator itself, which deliberately only ever signs
//     with an ordinary validator's own account.
//     On any other chain it needs --expect-genesis, and it returns only once
//     the transfer is in a finalized block.
//   - set-on-chain-scheduling (issue #281, owner decision 2026-12-10):
//     flips pallet-scheduling's OnChainSchedulingEnabled flag, a governance
//     act (ADR-049 §8) taken with the dev validators' keys like
//     verify-provider. Refuses any chain whose system_chain is not a dev spec
//     unless --i-know-this-is-not-dev is passed; waits for finalization and
//     reports the read-back value from finalized storage, never an assumed
//     success. make dev-up wires `--enable` in after the dev validators are
//     registered, idempotently.
//   - set-escrow-pause (ADR-049 §7): the emergency circuit breaker on
//     pallet-escrow, sent with the sudo key. --finality-stalled is for a
//     chain that stopped finalizing, where a call signed from the finalized
//     head is refused: it signs from a recent best block instead. Off unless
//     passed; refused while finality keeps up, while the node is syncing and
//     with --resume
//     (internal/blockchainbridge/recovery.go). Needs --expect-genesis on any
//     chain that is not a dev spec.
//   - verify-provider (ADR-049 Amendment 3, issue #337): DEV TOOL. A provider
//     is verified (Registered -> Verified) by a governance proposal run by
//     the validators, never by the Control Plane. This subcommand plays the
//     dev validators: with N validator signing key files it submits
//     Governance.propose(ProviderRegistry.set_status(provider, Verified))
//     signed by the first key, votes with the keys until two thirds of the
//     active set approved, waits out the timelock on the FINALIZED head,
//     executes, and reports the provider's status read back from finalized
//     storage. Every extrinsic is signed by a validator key -- never
//     sudo-wrapped, never by the bridge key. Refuses any chain that is not a
//     dev spec (no override flag: production validators propose and vote with
//     their own tooling). Idempotent: already Verified/Active is a no-op
//     (exit 0), a live identical proposal is resumed. make dev-up runs it.
//   - portal-key (ADR-027 Amendment 1): prints the public key an Agent
//     operator pins to accept this Portal. Read-only, needs no credential.
//
// Each subcommand only connects to the credential store it actually
// needs -- user/API-key/role commands never touch the chain,
// resolve-dispute and fund-account never touch Postgres.
package main

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/openinfra/network/internal/blockchainbridge"
	"github.com/openinfra/network/internal/eventlog"
	"github.com/openinfra/network/internal/pki"
	"github.com/openinfra/network/internal/portalindex"
	"github.com/openinfra/network/internal/projects"
	"github.com/openinfra/network/internal/providerjoin"
	"github.com/openinfra/network/internal/userauth"
	"github.com/openinfra/network/migrations"
)

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "controlplane-admin:", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	if len(args) == 0 {
		return usageError()
	}
	ctx := context.Background()

	switch args[0] {
	case "create-user", "issue-key", "revoke-key", "grant-role", "set-key-scope", "list-wildcard-keys":
		return runUserCommand(ctx, args)
	case "create-project", "set-quota":
		return runProjectCommand(ctx, args)
	case "revoke-provider":
		return runRevokeProvider(ctx, args)
	case "resolve-dispute":
		return runResolveDispute(ctx, args)
	case "fund-account":
		return runFundAccount(ctx, args)
	case "set-on-chain-scheduling":
		return runSetOnChainScheduling(ctx, args)
	case "set-escrow-pause":
		return runSetEscrowPause(ctx, args)
	case "verify-provider":
		return runVerifyProvider(ctx, args)
	case "export-attested-log":
		return runExportAttestedLog(ctx, args[1:])
	case "export-workload-log":
		return runExportWorkloadLog(ctx, args)
	case "portal-key":
		return runPortalKey(args, os.Stdout)
	default:
		return usageError()
	}
}

// runPortalKey prints the public key Agents pin to take commands from this
// Portal (ADR-027 Amendment 1). It reads only the Agent client certificate,
// named by the argument or by AGENT_CLIENT_TLS_CERT_FILE: no database, chain
// or private key.
func runPortalKey(args []string, out io.Writer) error {
	path := os.Getenv("AGENT_CLIENT_TLS_CERT_FILE")
	if len(args) == 2 {
		path = args[1]
	}
	if len(args) > 2 || path == "" {
		return errors.New("usage: controlplane-admin portal-key [agent-client-certificate.pem] (default: AGENT_CLIENT_TLS_CERT_FILE)")
	}
	certificate, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("read Agent client certificate: %w", err)
	}
	key, err := pki.PortalKey(certificate)
	if err != nil {
		return err
	}
	_, err = fmt.Fprintln(out, key)
	return err
}

// runExportWorkloadLog writes one workload's WORKLOAD_LIFECYCLE history to a
// file in the portable log format that cmd/observe reads (ADR-043 K9). It is
// a read-only Postgres operation on the event_log table, the same operational
// shape as the other admin commands: it needs this binary's own DATABASE_URL.
// The output file carries signatures, not trust: an observer must still be
// given the signer's public key out-of-band.
func runExportWorkloadLog(ctx context.Context, args []string) error {
	if len(args) != 3 {
		return errors.New("usage: controlplane-admin export-workload-log <workload-id> <out-file>")
	}
	workloadID, outPath := args[1], args[2]
	if len(workloadID) != 36 {
		return fmt.Errorf("workload id %q is not a UUID", workloadID)
	}

	databaseURL := os.Getenv("DATABASE_URL")
	if databaseURL == "" {
		return errors.New("DATABASE_URL is required")
	}
	pool, err := pgxpool.New(ctx, databaseURL)
	if err != nil {
		return fmt.Errorf("connect to Postgres: %w", err)
	}
	defer pool.Close()

	entries, err := eventlog.NewPostgresRepository(pool).ExportSubject(ctx, eventlog.SubjectWorkloadLifecycle, []byte(workloadID), 0, 0)
	if err != nil {
		return fmt.Errorf("export workload %s: %w", workloadID, err)
	}
	if len(entries) == 0 {
		return fmt.Errorf("no WORKLOAD_LIFECYCLE events for workload %s", workloadID)
	}
	data, err := portalindex.EncodeLog(entries)
	if err != nil {
		return fmt.Errorf("encode log: %w", err)
	}
	if err := os.WriteFile(outPath, data, 0o600); err != nil {
		return fmt.Errorf("write %s: %w", outPath, err)
	}
	fmt.Printf("exported: %d entries for workload %s to %s\n", len(entries), workloadID, outPath)
	return nil
}

// runRevokeProvider is ADR-027 §4's break-glass revocation path -- see the
// package doc comment. A direct Postgres write, the same operational
// shape as create-user/issue-key/revoke-key/grant-role above: an offline
// operation requiring this binary's own DATABASE_URL access, never a
// self-service RPC.
func runRevokeProvider(ctx context.Context, args []string) error {
	if len(args) != 2 {
		return errors.New("usage: controlplane-admin revoke-provider <provider-id>")
	}
	databaseURL := os.Getenv("DATABASE_URL")
	if databaseURL == "" {
		return errors.New("DATABASE_URL is required")
	}
	pool, err := pgxpool.New(ctx, databaseURL)
	if err != nil {
		return fmt.Errorf("configure PostgreSQL: %w", err)
	}
	defer pool.Close()
	if err := migrations.Apply(ctx, pool); err != nil {
		return fmt.Errorf("migrate PostgreSQL: %w", err)
	}
	repository := providerjoin.NewPostgresRepository(pool)
	if err := repository.RevokeProvider(ctx, args[1]); err != nil {
		return fmt.Errorf("revoke provider: %w", err)
	}
	fmt.Printf("provider %s is now REVOKED on this Control Plane -- its own scheduler excludes it immediately, mTLS connectivity cut within one revocation-reconciliation interval\n", args[1])
	fmt.Println("The chain is not changed: with on-chain scheduling it can still place orders on this provider. This Control Plane sends it nothing, so such an order fails and its lease is given back. Only a governance vote (set_status) suspends a provider on the chain.")
	return nil
}

func runUserCommand(ctx context.Context, args []string) error {
	databaseURL := os.Getenv("DATABASE_URL")
	if databaseURL == "" {
		return errors.New("DATABASE_URL is required")
	}
	pool, err := pgxpool.New(ctx, databaseURL)
	if err != nil {
		return fmt.Errorf("configure PostgreSQL: %w", err)
	}
	defer pool.Close()
	if err := migrations.Apply(ctx, pool); err != nil {
		return fmt.Errorf("migrate PostgreSQL: %w", err)
	}
	repository := userauth.NewPostgresRepository(pool)

	switch args[0] {
	case "create-user":
		if len(args) != 2 {
			return errors.New("usage: controlplane-admin create-user <display-name>")
		}
		return createUser(ctx, repository, args[1])
	case "issue-key":
		if len(args) != 2 {
			return errors.New("usage: controlplane-admin issue-key <user-id>")
		}
		return issueKey(ctx, repository, args[1])
	case "revoke-key":
		if len(args) != 2 {
			return errors.New("usage: controlplane-admin revoke-key <key-id>")
		}
		if err := repository.RevokeAPIKey(ctx, args[1]); err != nil {
			return fmt.Errorf("revoke key: %w", err)
		}
		fmt.Println("revoked")
		return nil
	case "grant-role":
		if len(args) != 3 {
			return errors.New("usage: controlplane-admin grant-role <user-id> <tenant|operator_readonly|operator_admin>")
		}
		return grantRole(ctx, repository, args[1], args[2])
	case "set-key-scope":
		if len(args) < 3 {
			return errors.New("usage: controlplane-admin set-key-scope <key-id> <entry>... (entry: * | <subject_type> | <subject_type>:<subject_id>)")
		}
		return setKeyScope(ctx, repository, args[1], args[2:])
	case "list-wildcard-keys":
		if len(args) != 1 {
			return errors.New("usage: controlplane-admin list-wildcard-keys")
		}
		return listWildcardKeys(ctx, repository)
	}
	return usageError()
}

// setKeyScope replaces a key's event-log scope. Passing "*" is the only way a
// key gets every subject, and the command says so when it happens.
func setKeyScope(ctx context.Context, repository *userauth.PostgresRepository, keyID string, entries []string) error {
	for _, entry := range entries {
		if entry == "" || strings.ContainsAny(entry, " \t\n") {
			return fmt.Errorf("invalid scope entry %q", entry)
		}
	}
	if err := repository.SetAPIKeyScope(ctx, keyID, entries); err != nil {
		return fmt.Errorf("set key scope: %w", err)
	}
	if slices.Contains(entries, userauth.WildcardScope) {
		fmt.Println("warning: this key now reads every subject (wildcard scope)")
	}
	fmt.Printf("scope set for key %s: %s\n", keyID, strings.Join(entries, ", "))
	return nil
}

// listWildcardKeys prints each active key that still holds the wildcard, so
// they can be narrowed later.
func listWildcardKeys(ctx context.Context, repository *userauth.PostgresRepository) error {
	keys, err := repository.ListWildcardAPIKeys(ctx)
	if err != nil {
		return fmt.Errorf("list wildcard keys: %w", err)
	}
	for _, key := range keys {
		fmt.Printf("%s\tuser=%s\tscope=%s\n", key.KeyID, key.UserID, strings.Join(key.SubjectScope, ","))
	}
	fmt.Printf("%d active key(s) hold the wildcard scope\n", len(keys))
	return nil
}

func createUser(ctx context.Context, repository *userauth.PostgresRepository, displayName string) error {
	user, err := repository.CreateUser(ctx, displayName)
	if err != nil {
		return fmt.Errorf("create user: %w", err)
	}
	fmt.Println("user_id:", user.UserID)
	return issueKey(ctx, repository, user.UserID)
}

func issueKey(ctx context.Context, repository *userauth.PostgresRepository, userID string) error {
	key, err := repository.CreateAPIKey(ctx, userID)
	if err != nil {
		return fmt.Errorf("create API key: %w", err)
	}
	fmt.Println("key_id:", key.KeyID)
	fmt.Println("api_key:", key.Raw, "  (shown once -- store it now; only its hash is kept)")
	return nil
}

// grantRole is ADR-016 §4's break-glass grant path: the only way a user
// becomes (or stops being) a dashboard operator. Deliberately the same
// operational shape as create-user/issue-key/revoke-key -- an offline
// Postgres write requiring this binary's own DATABASE_URL access, not a
// self-service RPC a logged-in user could call on themselves or anyone
// else.
func grantRole(ctx context.Context, repository *userauth.PostgresRepository, userID, role string) error {
	if !userauth.ValidRole(role) {
		return fmt.Errorf("%q must be exactly %q, %q, or %q", role, userauth.RoleTenant, userauth.RoleOperatorReadOnly, userauth.RoleOperatorAdmin)
	}
	if err := repository.SetRole(ctx, userID, role); err != nil {
		return fmt.Errorf("grant role: %w", err)
	}
	fmt.Printf("user %s is now role=%s\n", userID, role)
	return nil
}

// runProjectCommand is the offline-Postgres-write counterpart of
// runUserCommand above, for internal/projects (ADR-031 §3's Keystone-
// compatible project model): there is deliberately no self-service
// project-creation RPC either (same reasoning as create-user's own doc
// comment), so standing up a project -- and, for a fixture that needs to
// prove quota rejection, tightening its quota -- is this same kind of
// local/offline operation. Added for tests/e2e/suites/50-nova-placement.sh
// (issue #24), which otherwise has no way to mint the project a real
// Keystone-scoped token requires without hand-rolling SQL that duplicates
// this package's own AddMembership/SetQuota logic.
func runProjectCommand(ctx context.Context, args []string) error {
	databaseURL := os.Getenv("DATABASE_URL")
	if databaseURL == "" {
		return errors.New("DATABASE_URL is required")
	}
	pool, err := pgxpool.New(ctx, databaseURL)
	if err != nil {
		return fmt.Errorf("configure PostgreSQL: %w", err)
	}
	defer pool.Close()
	if err := migrations.Apply(ctx, pool); err != nil {
		return fmt.Errorf("migrate PostgreSQL: %w", err)
	}
	repository := projects.NewPostgresRepository(pool)

	switch args[0] {
	case "create-project":
		if len(args) != 3 {
			return errors.New("usage: controlplane-admin create-project <name> <owner-user-id>")
		}
		return createProject(ctx, repository, args[1], args[2])
	case "set-quota":
		if len(args) != 6 {
			return errors.New("usage: controlplane-admin set-quota <project-id> <max-cpu-millicores> <max-ram-mb> <max-storage-gb> <max-workloads>")
		}
		return setQuota(ctx, repository, args[1], args[2], args[3], args[4], args[5])
	}
	return usageError()
}

// createProject mints a new project and immediately adds owner-user-id as
// projects.RoleMember -- the smallest fixture a Keystone-scoped token
// request (POST /v3/auth/tokens with scope.project.id) needs: issueToken
// requires a real project_memberships row for the requesting user (see
// keystone.Server.issueToken/resolveScope), not just a project.
func createProject(ctx context.Context, repository *projects.PostgresRepository, name, ownerUserID string) error {
	project, err := repository.CreateProject(ctx, name, "")
	if err != nil {
		return fmt.Errorf("create project: %w", err)
	}
	if err := repository.AddMembership(ctx, project.ProjectID, ownerUserID, projects.RoleMember); err != nil {
		return fmt.Errorf("add membership: %w", err)
	}
	fmt.Println("project_id:", project.ProjectID)
	return nil
}

// setQuota parses and applies a project's resource ceiling (internal/
// projects.Quota) -- the fixture a quota-exceeded-rejection test needs, the
// same dimensions internal/openstackapi/nova's own
// TestCreateServerRejectsWhenProjectQuotaIsExceeded already exercises at
// the Go-test layer.
func setQuota(ctx context.Context, repository *projects.PostgresRepository, projectID, maxCPUMillicores, maxRAMMB, maxStorageGB, maxWorkloads string) error {
	cpu, err := strconv.ParseInt(maxCPUMillicores, 10, 64)
	if err != nil {
		return fmt.Errorf("parse max-cpu-millicores: %w", err)
	}
	ram, err := strconv.ParseInt(maxRAMMB, 10, 64)
	if err != nil {
		return fmt.Errorf("parse max-ram-mb: %w", err)
	}
	storage, err := strconv.ParseInt(maxStorageGB, 10, 64)
	if err != nil {
		return fmt.Errorf("parse max-storage-gb: %w", err)
	}
	workloads, err := strconv.ParseInt(maxWorkloads, 10, 32)
	if err != nil {
		return fmt.Errorf("parse max-workloads: %w", err)
	}
	if err := repository.SetQuota(ctx, projects.Quota{
		ProjectID: projectID, MaxCPUMillicores: cpu, MaxRAMMB: ram, MaxStorageGB: storage, MaxWorkloads: int32(workloads),
	}); err != nil {
		return fmt.Errorf("set quota: %w", err)
	}
	fmt.Println("quota set for project", projectID)
	return nil
}

// runResolveDispute takes pallet-network-validator's resolve_dispute through
// governance with the dev validators' keys (ADR-049 §5). A DEV tool: it refuses
// any chain that is not a dev spec.
func runResolveDispute(ctx context.Context, args []string) error {
	const usage = "usage: controlplane-admin resolve-dispute <provider-hex> <round> <dimension> (uphold <corrected-score-bps> | reject) --validator-key <pem-file> [--validator-key <pem-file> ...]"
	rest, keyFiles, err := splitValidatorKeys(args[1:])
	if err != nil {
		return fmt.Errorf("%w -- %s", err, usage)
	}
	if len(rest) < 4 || len(keyFiles) == 0 {
		return errors.New(usage)
	}
	provider, err := parseAccountHex(rest[0])
	if err != nil {
		return fmt.Errorf("parse provider: %w", err)
	}
	round, err := strconv.ParseUint(rest[1], 10, 64)
	if err != nil {
		return fmt.Errorf("parse round: %w", err)
	}
	dimension, err := blockchainbridge.ParseScoreDimension(rest[2])
	if err != nil {
		return err
	}
	uphold, correctedScoreBps, err := parseRuling(rest[3:])
	if err != nil {
		return fmt.Errorf("%w -- %s", err, usage)
	}
	rpcURL := os.Getenv("SUBSTRATE_RPC_URL")
	if rpcURL == "" {
		return errors.New("SUBSTRATE_RPC_URL is required")
	}
	chain, err := blockchainbridge.NewRPCClient(rpcURL, &http.Client{})
	if err != nil {
		return fmt.Errorf("configure Substrate RPC client: %w", err)
	}
	chainName, err := chain.SystemChain(ctx)
	if err != nil {
		return fmt.Errorf("read the chain spec name (system_chain): %w", err)
	}
	if !blockchainbridge.IsDevChainSpecName(chainName) {
		return fmt.Errorf("REFUSING to vote: the chain reports spec name %q, which is not a dev spec; on a real network the validators propose and vote with their own tooling (ADR-049)", chainName)
	}
	signers, err := blockchainbridge.ParseValidatorSigners(chain, keyFiles)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, governanceCommandTimeout)
	defer cancel()
	proposal, err := blockchainbridge.ResolveDispute(ctx, chain, blockchainbridge.GovernanceRun{
		Validators: signers,
		Progress:   governanceProgress("resolve-dispute"),
	}, provider, round, dimension, uphold, correctedScoreBps)
	if err != nil {
		return fmt.Errorf("resolve_dispute: %w", err)
	}
	fmt.Printf("governance proposal %d executed for provider=%s round=%d dimension=%s uphold=%t; its Governance.Executed event carries the call's result\n", proposal, rest[0], round, dimension, uphold)
	return nil
}

// governanceCommandTimeout bounds one propose-vote-execute command.
const governanceCommandTimeout = 10 * time.Minute

func governanceProgress(command string) func(format string, args ...any) {
	return func(format string, args ...any) {
		fmt.Fprintf(os.Stderr, "controlplane-admin: "+command+": "+format+"\n", args...)
	}
}

// splitValidatorKeys takes every `--validator-key <file>` out of args.
func splitValidatorKeys(args []string) (rest, keyFiles []string, err error) {
	for i := 0; i < len(args); i++ {
		if args[i] != "--validator-key" {
			rest = append(rest, args[i])
			continue
		}
		if i+1 >= len(args) {
			return nil, nil, errors.New("--validator-key needs a value")
		}
		i++
		keyFiles = append(keyFiles, args[i])
	}
	return rest, keyFiles, nil
}

// runFundAccount submits a plain balances transfer from whichever
// genesis-endowed account SUBSTRATE_SIGNER_KEY_FILE names -- the dev
// funding scripts pass the dedicated funder key (issue #312; the
// Control Plane's bridge key is never used for this, its
// submissions belong to the Control Plane alone) -- to dest. Local dev
// bootstrap only (see the package doc comment): gives a freshly
// generated Network Validator signing key (or a dev provider account)
// enough free balance for it to later call register_validator (or bond)
// itself with its own key, never sudo-wrapped or run on the recipient's
// behalf.
func runFundAccount(ctx context.Context, args []string) error {
	expected, args, err := takeExpectGenesis(args)
	if err != nil {
		return err
	}
	if len(args) != 3 {
		return errors.New("usage: controlplane-admin fund-account <account-hex> <amount> [--expect-genesis <0x hex>]")
	}
	rpcURL := os.Getenv("SUBSTRATE_RPC_URL")
	if rpcURL == "" {
		return errors.New("SUBSTRATE_RPC_URL is required")
	}
	signerKeyFile := os.Getenv("SUBSTRATE_SIGNER_KEY_FILE")
	if signerKeyFile == "" {
		return errors.New("SUBSTRATE_SIGNER_KEY_FILE is required (the genesis-endowed account funding this transfer -- the dev funding scripts pass the dedicated funder key, issue #312)")
	}
	dest, err := parseAccountHex(args[1])
	if err != nil {
		return fmt.Errorf("parse account: %w", err)
	}
	amount, err := strconv.ParseUint(args[2], 10, 64)
	if err != nil {
		return fmt.Errorf("parse amount: %w", err)
	}

	chain, err := blockchainbridge.NewRPCClient(rpcURL, &http.Client{})
	if err != nil {
		return fmt.Errorf("configure Substrate RPC client: %w", err)
	}
	registrar, err := blockchainbridge.NewRegistrarFromPKCS8File(chain, signerKeyFile)
	if err != nil {
		return fmt.Errorf("configure bridge signer: %w", err)
	}
	if err := bindToChain(ctx, chain, registrar, expected); err != nil {
		return err
	}
	if expected != nil {
		ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
		defer cancel()
		block, err := registrar.FundAccountFinalized(ctx, dest, amount)
		if errors.Is(err, blockchainbridge.ErrOtherChain) {
			return fmt.Errorf("nothing was signed: %w", err)
		}
		if err != nil {
			return fmt.Errorf("transfer_allow_death: %w -- it may still land: read the account's balance before you run this again", err)
		}
		fmt.Printf("transfer_allow_death finalized in block %d: %d to %s\n", block, amount, args[1])
		return nil
	}
	if err := registrar.FundAccount(ctx, dest, amount); err != nil {
		return fmt.Errorf("transfer_allow_death: %w", err)
	}
	fmt.Printf("transfer_allow_death submitted: %d to %s\n", amount, args[1])
	return nil
}

// runSetOnChainScheduling flips pallet-scheduling's OnChainSchedulingEnabled
// flag -- issue #281's tool, owner decision 2026-12-10. The flip is a
// governance act (ADR-049 §8), taken through pallet-governance with the dev
// validators' keys.
//
// The tool waits for finalization, reads OnChainSchedulingEnabled back from
// FINALIZED storage and reports the actual value. It refuses any chain whose
// system_chain is not a dev spec (openinfra-dev / openinfra-local) unless
// --i-know-this-is-not-dev is passed. make dev-up runs `--enable` after the dev
// validators are registered; the already-in-target-state path is a no-op, so
// reruns are idempotent.
func runSetOnChainScheduling(ctx context.Context, args []string) error {
	var (
		enable               bool
		enableOrDisableGiven bool
		notDevAcknowledged   bool
	)
	rest, keyFiles, err := splitValidatorKeys(args[1:])
	if err != nil {
		return err
	}
	for _, arg := range rest {
		switch arg {
		case "--enable":
			if enableOrDisableGiven {
				return errors.New("set-on-chain-scheduling takes exactly one of --enable or --disable")
			}
			enable = true
			enableOrDisableGiven = true
		case "--disable":
			if enableOrDisableGiven {
				return errors.New("set-on-chain-scheduling takes exactly one of --enable or --disable")
			}
			enable = false
			enableOrDisableGiven = true
		case "--i-know-this-is-not-dev":
			notDevAcknowledged = true
		default:
			return fmt.Errorf("unknown argument %q -- usage: controlplane-admin set-on-chain-scheduling --enable|--disable --validator-key <pem-file> ... [--i-know-this-is-not-dev]", arg)
		}
	}
	if !enableOrDisableGiven || len(keyFiles) == 0 {
		return errors.New("usage: controlplane-admin set-on-chain-scheduling --enable|--disable --validator-key <pem-file> [--validator-key <pem-file> ...] [--i-know-this-is-not-dev]")
	}
	rpcURL := os.Getenv("SUBSTRATE_RPC_URL")
	if rpcURL == "" {
		return errors.New("SUBSTRATE_RPC_URL is required")
	}
	chain, err := blockchainbridge.NewRPCClient(rpcURL, &http.Client{})
	if err != nil {
		return fmt.Errorf("configure Substrate RPC client: %w", err)
	}

	// The chain-spec guard (fund-dev-providers.sh's required-test-7 idiom,
	// applied to a root act): system_chain must name one of the two dev
	// specs, or the operator must have explicitly acknowledged that this
	// is not a production chain. The check runs BEFORE anything is signed.
	chainName, err := chain.SystemChain(ctx)
	if err != nil {
		return fmt.Errorf("read the chain spec name (system_chain): %w", err)
	}
	if !blockchainbridge.IsDevChainSpecName(chainName) {
		if !notDevAcknowledged {
			return fmt.Errorf("REFUSING to flip the flag: the chain at %s reports spec name %q, which is neither dev spec (openinfra-dev / openinfra-local -- blockchain/node/src/chain_spec.rs); on a real network this flip is governance's call (ADR-038 §8) -- pass --i-know-this-is-not-dev ONLY if you are certain this is not a production chain", rpcURL, chainName)
		}
		fmt.Fprintf(os.Stderr, "controlplane-admin: WARNING -- the chain at %s reports spec name %q, which is not a dev spec; proceeding only because --i-know-this-is-not-dev was passed (on a real network this flip is governance's call, ADR-038 §8)\n", rpcURL, chainName)
	}

	signers, err := blockchainbridge.ParseValidatorSigners(chain, keyFiles)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, governanceCommandTimeout)
	defer cancel()
	already, verified, err := blockchainbridge.EnsureOnChainScheduling(ctx, chain, enable, blockchainbridge.GovernanceRun{
		Validators: signers,
		Progress:   governanceProgress("set-on-chain-scheduling"),
	})
	if err != nil {
		return fmt.Errorf("set_on_chain_scheduling(%t): %w", enable, err)
	}
	if already {
		fmt.Printf("OnChainSchedulingEnabled is already %t -- nothing submitted (idempotent no-op)\n", enable)
	}
	fmt.Printf("OnChainSchedulingEnabled = %t (read back from finalized storage, head %s)\n", verified.Enabled, verified.Head)
	return nil
}

// takeExpectGenesis removes --expect-genesis <0x hex> from args. nil when it is not there.
func takeExpectGenesis(args []string) (*[32]byte, []string, error) {
	var expected *[32]byte
	var rest []string
	for i := 0; i < len(args); i++ {
		if args[i] != "--expect-genesis" {
			rest = append(rest, args[i])
			continue
		}
		if i+1 >= len(args) || expected != nil {
			return nil, nil, errors.New("--expect-genesis takes the chain's genesis hash (0x + 64 hex digits), once")
		}
		i++
		decoded, err := hex.DecodeString(strings.TrimPrefix(args[i], "0x"))
		if err != nil || len(decoded) != 32 {
			return nil, nil, fmt.Errorf("--expect-genesis %q is not a genesis hash (0x + 64 hex digits)", args[i])
		}
		expected = (*[32]byte)(decoded)
	}
	return expected, rest, nil
}

// bindToChain makes registrar sign for the chain the operator named and for no
// other. Only a dev chain may go unnamed.
func bindToChain(ctx context.Context, chain *blockchainbridge.RPCClient, registrar *blockchainbridge.Registrar, expected *[32]byte) error {
	if expected != nil {
		registrar.ExpectGenesis(*expected)
		return nil
	}
	name, err := chain.SystemChain(ctx)
	if err != nil {
		return fmt.Errorf("read the chain spec name (system_chain): %w", err)
	}
	if !blockchainbridge.IsDevChainSpecName(name) {
		return fmt.Errorf("refusing to sign: the chain %q is not a dev chain, so it must be named with --expect-genesis <0x hex>, the genesis hash of a node started from the published spec file", name)
	}
	return nil
}

const setEscrowPauseUsage = "usage: controlplane-admin set-escrow-pause --pause [--finality-stalled] | --resume  [--expect-genesis <0x hex>]"

type escrowPauseArgs struct {
	pause, finalityStalled bool
}

func parseSetEscrowPause(args []string) (escrowPauseArgs, error) {
	var parsed escrowPauseArgs
	given := false
	for _, arg := range args {
		switch arg {
		case "--pause", "--resume":
			if given {
				return escrowPauseArgs{}, errors.New("set-escrow-pause takes exactly one of --pause or --resume")
			}
			parsed.pause = arg == "--pause"
			given = true
		case "--finality-stalled":
			parsed.finalityStalled = true
		default:
			return escrowPauseArgs{}, fmt.Errorf("unknown argument %q -- %s", arg, setEscrowPauseUsage)
		}
	}
	if !given {
		return escrowPauseArgs{}, errors.New(setEscrowPauseUsage)
	}
	if parsed.finalityStalled && !parsed.pause {
		return escrowPauseArgs{}, blockchainbridge.ErrResumeNeedsFinality
	}
	return parsed, nil
}

// runSetEscrowPause pauses or resumes pallet-escrow with the sudo key.
func runSetEscrowPause(ctx context.Context, args []string) error {
	expected, args, err := takeExpectGenesis(args)
	if err != nil {
		return err
	}
	parsed, err := parseSetEscrowPause(args[1:])
	if err != nil {
		return err
	}
	rpcURL := os.Getenv("SUBSTRATE_RPC_URL")
	if rpcURL == "" {
		return errors.New("SUBSTRATE_RPC_URL is required")
	}
	signerKeyFile := os.Getenv("SUBSTRATE_SIGNER_KEY_FILE")
	if signerKeyFile == "" {
		return errors.New("SUBSTRATE_SIGNER_KEY_FILE is required (the sudo key; on the dev stack deployments/local/sudo/sudo-key.pem)")
	}
	chain, err := blockchainbridge.NewRPCClient(rpcURL, &http.Client{})
	if err != nil {
		return fmt.Errorf("configure Substrate RPC client: %w", err)
	}
	registrar, err := blockchainbridge.NewRegistrarFromPKCS8File(chain, signerKeyFile)
	if err != nil {
		return fmt.Errorf("configure signer: %w", err)
	}
	if err := bindToChain(ctx, chain, registrar, expected); err != nil {
		return err
	}
	if parsed.finalityStalled {
		fmt.Fprintln(os.Stderr, "controlplane-admin: --finality-stalled: the call will be signed from a block that is NOT finalized, and is dropped if that block is reorganised away")
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	result, err := registrar.SetEscrowPaused(ctx, parsed.pause, parsed.finalityStalled)
	if err != nil {
		if errors.Is(err, blockchainbridge.ErrFinalityStalled) {
			return fmt.Errorf("set_paused(%t): %w -- run again with --finality-stalled", parsed.pause, err)
		}
		return fmt.Errorf("set_paused(%t): %w", parsed.pause, err)
	}
	state := "finalized"
	if !result.Final {
		state = "NOT finalized: check it again once finality resumes; sending the pause again is safe"
	}
	fmt.Printf("escrow paused=%t in block %d (%s)\n", parsed.pause, result.Block, state)
	return nil
}

// runVerifyProvider is ADR-049 Amendment 3's dev verification tool -- see the
// package doc comment. Usage:
//
//	controlplane-admin verify-provider <provider-hex> --validator-key <pem> [--validator-key <pem> ...]
//	    [--timeout 10m] [--timelock-wait 10m]
//
// SUBSTRATE_RPC_URL names the chain; the validator keys are the PKCS#8 PEM
// Ed25519 files networkvalidator's VALIDATOR_SIGNER_KEY_FILE takes (the dev
// ones live under deployments/local/validators/).
func runVerifyProvider(ctx context.Context, args []string) error {
	const usage = "usage: controlplane-admin verify-provider <provider-hex> --validator-key <pem-file> [--validator-key <pem-file> ...] [--timeout <duration>] [--timelock-wait <duration>]"
	var (
		providerArg  string
		keyFiles     []string
		timeout      = 10 * time.Minute
		timelockWait = 10 * time.Minute
	)
	rest := args[1:]
	for i := 0; i < len(rest); i++ {
		arg := rest[i]
		value := func() (string, error) {
			if i+1 >= len(rest) {
				return "", fmt.Errorf("%s needs a value -- %s", arg, usage)
			}
			i++
			return rest[i], nil
		}
		switch arg {
		case "--validator-key":
			v, err := value()
			if err != nil {
				return err
			}
			keyFiles = append(keyFiles, v)
		case "--timeout", "--timelock-wait":
			v, err := value()
			if err != nil {
				return err
			}
			d, err := time.ParseDuration(v)
			if err != nil || d <= 0 {
				return fmt.Errorf("%s %q is not a positive duration", arg, v)
			}
			if arg == "--timeout" {
				timeout = d
			} else {
				timelockWait = d
			}
		default:
			if len(arg) > 0 && arg[0] == '-' {
				return fmt.Errorf("unknown argument %q -- %s", arg, usage)
			}
			if providerArg != "" {
				return fmt.Errorf("unexpected extra argument %q -- %s", arg, usage)
			}
			providerArg = arg
		}
	}
	if providerArg == "" || len(keyFiles) == 0 {
		return errors.New(usage)
	}
	provider, err := parseAccountHex(strings.TrimPrefix(providerArg, "0x"))
	if err != nil {
		return fmt.Errorf("parse provider: %w", err)
	}
	rpcURL := os.Getenv("SUBSTRATE_RPC_URL")
	if rpcURL == "" {
		return errors.New("SUBSTRATE_RPC_URL is required")
	}

	chain, err := blockchainbridge.NewRPCClient(rpcURL, &http.Client{})
	if err != nil {
		return fmt.Errorf("configure Substrate RPC client: %w", err)
	}
	signers, err := blockchainbridge.ParseValidatorSigners(chain, keyFiles)
	if err != nil {
		return err
	}

	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	result, err := blockchainbridge.VerifyProvider(ctx, chain, blockchainbridge.VerifyProviderOptions{
		Provider:        provider,
		Validators:      signers,
		MaxTimelockWait: timelockWait,
		Progress: func(format string, args ...any) {
			fmt.Fprintf(os.Stderr, "controlplane-admin: verify-provider: "+format+"\n", args...)
		},
	})
	if err != nil {
		return fmt.Errorf("verify-provider: %w", err)
	}
	switch result.Outcome {
	case blockchainbridge.VerifyOutcomeAlreadyVerified:
		fmt.Printf("provider %x is already Verified -- nothing submitted (idempotent no-op)\n", provider)
	case blockchainbridge.VerifyOutcomeAlreadyActive:
		fmt.Printf("provider %x is already Active -- nothing submitted (idempotent no-op)\n", provider)
	default:
		fmt.Printf("governance proposal %d executed\n", result.ProposalID)
	}
	statusName := map[byte]string{0: "Registered", 1: "Verified", 2: "Active"}[result.Status]
	fmt.Printf("provider %x status = %s (read back from finalized storage, head %d)\n", provider, statusName, result.HeadNumber)
	return nil
}

func parseAccountHex(value string) ([32]byte, error) {
	var account [32]byte
	decoded, err := hex.DecodeString(value)
	if err != nil {
		return account, fmt.Errorf("%q is not valid hex: %w", value, err)
	}
	if len(decoded) != 32 {
		return account, fmt.Errorf("%q decodes to %d bytes, want 32", value, len(decoded))
	}
	copy(account[:], decoded)
	return account, nil
}

func parseUpholdOrReject(value string) (bool, error) {
	switch value {
	case "uphold":
		return true, nil
	case "reject":
		return false, nil
	default:
		return false, fmt.Errorf("%q must be exactly \"uphold\" or \"reject\"", value)
	}
}

// parseRuling reads "uphold <corrected-score-bps>" or "reject".
func parseRuling(args []string) (bool, *uint16, error) {
	uphold, err := parseUpholdOrReject(args[0])
	if err != nil {
		return false, nil, err
	}
	if !uphold {
		if len(args) != 1 {
			return false, nil, errors.New("reject takes no score")
		}
		return false, nil, nil
	}
	if len(args) != 2 {
		return false, nil, errors.New("uphold needs the score the round should have had, in basis points")
	}
	score, err := strconv.ParseUint(args[1], 10, 16)
	if err != nil || score > 10_000 {
		return false, nil, fmt.Errorf("corrected score %q must be between 0 and 10000", args[1])
	}
	corrected := uint16(score)
	return true, &corrected, nil
}

func usageError() error {
	return errors.New("usage: controlplane-admin <create-user <display-name> | issue-key <user-id> | revoke-key <key-id> | grant-role <user-id> <tenant|operator_readonly|operator_admin> | create-project <name> <owner-user-id> | set-quota <project-id> <max-cpu-millicores> <max-ram-mb> <max-storage-gb> <max-workloads> | revoke-provider <provider-id> | resolve-dispute <provider-hex> <round> <dimension> (uphold <corrected-score-bps> | reject) --validator-key <pem-file> ... | fund-account <account-hex> <amount> | set-on-chain-scheduling --enable|--disable --validator-key <pem-file> ... [--i-know-this-is-not-dev] | set-escrow-pause --pause [--finality-stalled] | --resume | verify-provider <provider-hex> --validator-key <pem-file> [--validator-key <pem-file> ...] [--timeout <duration>] [--timelock-wait <duration>] | portal-key [agent-client-certificate.pem]>")
}

// runExportAttestedLog writes one provider's Agent-signed log for one workload
// (subject PROVIDER_ATTESTED, keyed "<provider_id>:<workload_id>"). The output
// carries signatures, not trust: an observer is still given the provider's key
// out-of-band.
func runExportAttestedLog(ctx context.Context, args []string) error {
	if len(args) != 3 {
		return errors.New("usage: controlplane-admin export-attested-log <provider-id> <workload-id> <out-file>")
	}
	providerID, workloadID, outPath := args[0], args[1], args[2]
	if providerID == "" || strings.Contains(providerID, ":") {
		return fmt.Errorf("provider id %q is not usable as a subject part", providerID)
	}
	if len(workloadID) != 36 {
		return fmt.Errorf("workload id %q is not a UUID", workloadID)
	}
	databaseURL := os.Getenv("DATABASE_URL")
	if databaseURL == "" {
		return errors.New("DATABASE_URL is required")
	}
	pool, err := pgxpool.New(ctx, databaseURL)
	if err != nil {
		return fmt.Errorf("connect to Postgres: %w", err)
	}
	defer pool.Close()

	subject := []byte(providerID + ":" + workloadID)
	entries, err := eventlog.NewPostgresRepository(pool).ExportSubject(ctx, eventlog.SubjectProviderAttested, subject, 0, 0)
	if err != nil {
		return fmt.Errorf("export attested log %s: %w", string(subject), err)
	}
	if len(entries) == 0 {
		return fmt.Errorf("no PROVIDER_ATTESTED events for %s", string(subject))
	}
	data, err := portalindex.EncodeLog(entries)
	if err != nil {
		return fmt.Errorf("encode log: %w", err)
	}
	if err := os.WriteFile(outPath, data, 0o600); err != nil {
		return fmt.Errorf("write %s: %w", outPath, err)
	}
	fmt.Printf("exported %d PROVIDER_ATTESTED entries to %s\n", len(entries), outPath)
	return nil
}
