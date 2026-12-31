// Command networkvalidator is a Network Validator's full local process
// (ADR-013, docs/adr/013-network-validator-daemon.md): identity and
// lifecycle (register/status/request-exit/withdraw, slice 1), the
// continuous challenge loop (run, slice 4 / issue #78) that discovers
// assigned providers, calls their Agent's SolveChallenge over mTLS,
// scores the response, and submits evidence/closes rounds on
// pallet-network-validator, and disputing a closed round (dispute, slice
// 5) as a deliberate, attributable human action -- never automated by the
// challenge loop itself. Every extrinsic here is signed directly by this
// binary's own operator-supplied key -- never sudo-wrapped, never routed
// through the Control Plane -- the exact trust boundary ADR-011
// introduced.
//
// resolve_dispute (also slice 5) is deliberately not in this binary: the
// pallet gates it to SuspensionOrigin (EnsureRoot in this runtime), so
// only the Control Plane's own bridge account can call it -- see
// cmd/controlplane-admin's resolve-dispute instead.
package main

import (
	"context"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/openinfra/network/internal/blockchainbridge"
	"github.com/openinfra/network/internal/networkvalidator"
)

// exitNotRegistered is what `status` exits with when the signer has no
// validator record on the finalized chain. Scripts (deployments/scripts/
// bootstrap-network-validators.sh) read this code instead of matching text.
const exitNotRegistered = 3

// errNotRegistered is returned by printStatus after it prints the message.
var errNotRegistered = errors.New("not registered")

func main() {
	err := run(os.Args[1:])
	if err != nil && !errors.Is(err, errNotRegistered) {
		fmt.Fprintln(os.Stderr, "networkvalidator:", err)
	}
	os.Exit(exitCode(err))
}

// exitCode maps run's result to the process exit status.
func exitCode(err error) int {
	switch {
	case err == nil:
		return 0
	case errors.Is(err, errNotRegistered):
		return exitNotRegistered
	default:
		return 1
	}
}

func run(args []string) error {
	if len(args) == 0 {
		return usageError()
	}
	if args[0] == "mailboxes" {
		return printMailboxes(args[1:])
	}
	rpcURL := os.Getenv("SUBSTRATE_RPC_URL")
	if rpcURL == "" {
		return errors.New("SUBSTRATE_RPC_URL is required")
	}
	if args[0] == "authority" {
		chain, err := blockchainbridge.NewRPCClient(rpcURL, &http.Client{})
		if err != nil {
			return fmt.Errorf("configure Substrate RPC client: %w", err)
		}
		if done, err := authorityReads(context.Background(), chain, args[1:]); done {
			return err
		}
	}
	keyFile := os.Getenv("VALIDATOR_SIGNER_KEY_FILE")
	if keyFile == "" {
		return errors.New("VALIDATOR_SIGNER_KEY_FILE is required (a PKCS#8 PEM Ed25519 key, distinct from any Control Plane bridge or provider key)")
	}
	chain, err := blockchainbridge.NewRPCClient(rpcURL, chainRPCHTTPClient())
	if err != nil {
		return fmt.Errorf("configure Substrate RPC client: %w", err)
	}
	registrar, err := blockchainbridge.NewRegistrarFromPKCS8File(chain, keyFile)
	if err != nil {
		return fmt.Errorf("configure validator signer: %w", err)
	}
	ctx := context.Background()
	// After a rotation the key file holds another key than the identity's own.
	if err := registrar.ResolveIdentity(ctx); err != nil {
		return fmt.Errorf("resolve the validator identity: %w", err)
	}

	switch args[0] {
	case "register":
		if len(args) != 2 {
			return errors.New("usage: networkvalidator register <stake>")
		}
		stake, err := strconv.ParseUint(args[1], 10, 64)
		if err != nil {
			return fmt.Errorf("parse stake: %w", err)
		}
		if err := registrar.RegisterValidator(ctx, stake); err != nil {
			return fmt.Errorf("register_validator: %w", err)
		}
		fmt.Println("register_validator submitted; run `status` once it finalizes")
		return nil
	case "request-exit":
		if len(args) != 1 {
			return errors.New("usage: networkvalidator request-exit")
		}
		if err := registrar.RequestExit(ctx); err != nil {
			return fmt.Errorf("request_exit: %w", err)
		}
		fmt.Println("request_exit submitted; run `status` to confirm it (governance keeps three admitted validators). The stake unlocks after the unbonding period")
		return nil
	case "withdraw":
		if len(args) != 1 {
			return errors.New("usage: networkvalidator withdraw")
		}
		if err := registrar.WithdrawUnbonded(ctx); err != nil {
			return fmt.Errorf("withdraw_unbonded: %w", err)
		}
		fmt.Println("withdraw_unbonded submitted")
		return nil
	case "status":
		if len(args) != 1 {
			return errors.New("usage: networkvalidator status")
		}
		return printStatus(ctx, chain, registrar)
	case "run":
		if len(args) != 1 {
			return errors.New("usage: networkvalidator run")
		}
		return runLoop(chain, registrar)
	case "rotate-key":
		if len(args) != 2 {
			return errors.New("usage: networkvalidator rotate-key <new-key.pem>")
		}
		return rotateKey(ctx, chain, registrar, args[1])
	case "dispute":
		if len(args) != 4 {
			return errors.New("usage: networkvalidator dispute <provider-hex> <round> <dimension>")
		}
		return dispute(ctx, registrar, args[1], args[2], args[3])
	case "propose-upgrade", "approve-upgrade", "reject-proposal", "execute-upgrade", "apply-upgrade":
		command, err := parseUpgradeCommand(args)
		if err != nil {
			return err
		}
		return runUpgradeCommand(ctx, registrar, command)
	case "governance":
		return runGovernance(ctx, chain, registrar, args[1:])
	case "authority":
		return runAuthority(ctx, chain, registrar, args[1:])
	case "expire-dispute":
		if len(args) != 4 {
			return errors.New("usage: networkvalidator expire-dispute <provider-hex> <round> <dimension>")
		}
		return expireDispute(ctx, registrar, args[1], args[2], args[3])
	default:
		return usageError()
	}
}

// rotateKey moves the validator to the key in newKeyFile (ADR-049 Amendment 6).
// The account, stake and record stay; the old key signs nothing any more.
func rotateKey(ctx context.Context, chain *blockchainbridge.RPCClient, registrar *blockchainbridge.Registrar, newKeyFile string) error {
	next, err := blockchainbridge.NewRegistrarFromPKCS8File(chain, newKeyFile)
	if err != nil {
		return fmt.Errorf("read the new key: %w", err)
	}
	// The chain is about to make this file the only way to act for the
	// account: it has to be on disk first.
	if err := syncFile(newKeyFile); err != nil {
		return fmt.Errorf("flush the new key to disk: %w", err)
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	if err := registrar.RotateKey(ctx, next); err != nil {
		return fmt.Errorf("rotate the key: %w", err)
	}
	// Agents refresh the validator list every 30 s and score a refused
	// challenge as zero: a daemon started now would be refused.
	fmt.Println("rotated; waiting two minutes for the Agents to learn the new key")
	time.Sleep(agentsLearnKey)
	fmt.Printf("set VALIDATOR_SIGNER_KEY_FILE to %s and restart the daemon\n", newKeyFile)
	return nil
}

// agentsLearnKey is how long rotate-key waits before telling the operator to
// restart the daemon.
const agentsLearnKey = 2 * time.Minute

// syncFile flushes a file and its directory entry.
func syncFile(path string) error {
	for _, name := range []string{path, filepath.Dir(path)} {
		file, err := os.Open(name)
		if err != nil {
			return err
		}
		err = file.Sync()
		if closeErr := file.Close(); err == nil {
			err = closeErr
		}
		if err != nil {
			return err
		}
	}
	return nil
}

// dispute is ADR-013 slice 5's manual, explicit CLI action (deliberately
// not something the challenge loop triggers automatically -- see
// Registrar.DisputeRound's doc comment). Only the validator side of
// dispute_round's authorization is reachable from this binary: a
// provider has no independent chain-signing path in this MVP.
func dispute(ctx context.Context, registrar *blockchainbridge.Registrar, providerHex, roundArg, dimensionArg string) error {
	provider, round, dimension, err := parseRoundArgs(providerHex, roundArg, dimensionArg)
	if err != nil {
		return err
	}
	if err := registrar.DisputeRound(ctx, provider, round, dimension); err != nil {
		return fmt.Errorf("dispute_round: %w", err)
	}
	fmt.Printf("dispute_round submitted for provider=%s round=%d dimension=%s; it reserves a dispute bond, burned if governance rejects the dispute and returned otherwise\n", providerHex, round, dimension)
	return nil
}

// expireDispute rejects a dispute governance has not ruled on in time, so
// the validators counted in the round are no longer held by it.
func expireDispute(ctx context.Context, registrar *blockchainbridge.Registrar, providerHex, roundArg, dimensionArg string) error {
	provider, round, dimension, err := parseRoundArgs(providerHex, roundArg, dimensionArg)
	if err != nil {
		return err
	}
	if err := registrar.ExpireDispute(ctx, provider, round, dimension); err != nil {
		return fmt.Errorf("expire_dispute: %w", err)
	}
	fmt.Printf("expire_dispute submitted for provider=%s round=%d dimension=%s\n", providerHex, round, dimension)
	return nil
}

func parseRoundArgs(providerHex, roundArg, dimensionArg string) (provider [32]byte, round uint64, dimension blockchainbridge.ScoreDimension, err error) {
	provider, err = parseAccountHex(providerHex)
	if err != nil {
		return provider, 0, 0, fmt.Errorf("parse provider: %w", err)
	}
	round, err = strconv.ParseUint(roundArg, 10, 64)
	if err != nil {
		return provider, 0, 0, fmt.Errorf("parse round: %w", err)
	}
	dimension, err = blockchainbridge.ParseScoreDimension(dimensionArg)
	return provider, round, dimension, err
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

func printStatus(ctx context.Context, chain *blockchainbridge.RPCClient, registrar *blockchainbridge.Registrar) error {
	account := registrar.Account()
	record, found, err := chain.FinalizedValidatorRecord(ctx, account)
	if err != nil {
		return fmt.Errorf("read validator record: %w", err)
	}
	if !found {
		fmt.Println("not registered -- run `register <stake>`")
		return errNotRegistered
	}
	fmt.Printf("status: %s\n", record.Status)
	fmt.Printf("stake: %d\n", record.Stake)
	fmt.Printf("registered_at: block %d\n", record.RegisteredAt)
	if record.Status == blockchainbridge.ValidatorExiting {
		fmt.Printf("withdrawable_at: block %d\n", record.AvailableAt)
	}
	if record.Status == blockchainbridge.ValidatorActive {
		first, admitted, err := chain.FinalizedGovernanceMembership(ctx, account)
		if err != nil {
			return fmt.Errorf("read governance membership: %w", err)
		}
		if admitted {
			fmt.Printf("governance: admitted, votes on proposals from %d\n", first)
		} else {
			fmt.Println("governance: not admitted (the sitting validators admit a new one)")
		}
		fmt.Println("note: run `networkvalidator run` to start challenging assigned providers and submitting evidence")
	}
	return nil
}

// runLoop wires up and starts networkvalidator.Run: everything the
// challenge loop needs beyond the chain client and Registrar already
// constructed by run() above. Configured through environment variables,
// matching this binary's existing SUBSTRATE_RPC_URL/
// VALIDATOR_SIGNER_KEY_FILE convention rather than introducing a flag
// parser for a single new subcommand -- except the round length, which
// since ADR-047 §1 (issue #240) is not configurable at all: it is read
// from the chain's runtime metadata (ResolveRoundLength), because the
// pallet now enforces the round window on every submission.
func runLoop(chain *blockchainbridge.RPCClient, registrar *blockchainbridge.Registrar) error {
	dashboardBaseURL := os.Getenv("DASHBOARD_BASE_URL")
	if dashboardBaseURL == "" {
		return errors.New("DASHBOARD_BASE_URL is required for `run` (the Control Plane dashboard's base URL, e.g. http://127.0.0.1:8080 -- serves ADR-013 §2's GET /api/v1/agent-endpoint/{provider_id})")
	}
	resolver, err := networkvalidator.NewEndpointResolver(dashboardBaseURL)
	if err != nil {
		return fmt.Errorf("configure agent-endpoint resolver: %w", err)
	}

	clientCert, err := registrar.ClientIdentity()
	if err != nil {
		return fmt.Errorf("build mTLS client identity: %w", err)
	}

	var agentCAPool *x509.CertPool
	if caFile := os.Getenv("AGENT_SERVER_CA_FILE"); caFile != "" {
		pem, err := os.ReadFile(caFile)
		if err != nil {
			return fmt.Errorf("read AGENT_SERVER_CA_FILE: %w", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return errors.New("AGENT_SERVER_CA_FILE contains no usable certificate")
		}
		agentCAPool = pool
	} else {
		// See challenge.go's callSolveChallenge doc comment for the full
		// discussion: without a CA to verify an Agent's server
		// certificate against, this validator cannot authenticate which
		// server it is really talking to. This is loud on purpose.
		fmt.Fprintln(os.Stderr, "networkvalidator: WARNING -- AGENT_SERVER_CA_FILE is not set; Agent TLS server certificates will NOT be verified (InsecureSkipVerify). This validator's mTLS client identity is still fully verified by the Agent; what is weakened is only this validator's assurance that it is really talking to the Agent it intends to challenge. Set AGENT_SERVER_CA_FILE to the Control Plane's public CA certificate to close this gap.")
	}

	// ADR-047 §1 (issue #240): the round length is a protocol constant,
	// not an operator convention -- pallet-network-validator derives
	// `round = block_number / RoundLength` and enforces the window on
	// every evidence/close call, so this daemon must use the chain's own
	// value. It is read from runtime metadata at startup; the former
	// ROUND_LENGTH_BLOCKS override is gone on purpose: a value disagreeing
	// with the chain could only get this validator's submissions rejected.
	// Read against context.Background(): this is a one-shot startup read,
	// and the signal context below does not exist yet.
	roundLength, roundLengthErr := networkvalidator.ResolveRoundLength(context.Background(), chain)
	if roundLengthErr != nil {
		// Loud, never silent: the fallback keeps a pre-upgrade chain (or a
		// transient RPC failure) running with the daemon's historical
		// default -- which is also the value the runtime constant ships
		// with, so agreement with the chain survives even a parse failure
		// on an upgraded chain -- but the operator must be able to see
		// that the value did not come from the chain.
		fmt.Fprintf(os.Stderr, "networkvalidator: WARNING -- could not read RoundLength from runtime metadata (%v); falling back to %d blocks (the runtime constant's value). On a chain predating ADR-047 §1 this is expected; on an upgraded chain, check node RPC access.\n", roundLengthErr, networkvalidator.DefaultRoundLengthBlocks)
	}

	// The quorum decides whether a close is worth calling, so it is read from
	// the chain too.
	minQuorum, minQuorumErr := networkvalidator.ResolveMinQuorum(context.Background(), chain)
	if minQuorumErr != nil {
		fmt.Fprintf(os.Stderr, "networkvalidator: WARNING -- could not read MinQuorum from runtime metadata (%v); falling back to %d\n", minQuorumErr, minQuorum)
	}

	pollInterval := networkvalidator.DefaultPollInterval
	if raw := os.Getenv("POLL_INTERVAL_SECONDS"); raw != "" {
		parsed, err := strconv.ParseUint(raw, 10, 32)
		if err != nil {
			return fmt.Errorf("parse POLL_INTERVAL_SECONDS: %w", err)
		}
		pollInterval = time.Duration(parsed) * time.Second
	}

	// RR3: an endpoint in a private or other non-public range is refused unless
	// this dev option is set. Local compose stacks set it, since their Agents sit on
	// the Docker network's private addresses. Never set it in production.
	allowPrivateEndpoints := os.Getenv("VALIDATOR_ALLOW_PRIVATE_ENDPOINTS") == "true"
	if allowPrivateEndpoints {
		fmt.Println("networkvalidator: VALIDATOR_ALLOW_PRIVATE_ENDPOINTS=true: private and other non-public agent addresses are dialed (dev only)")
	}
	// ADR-013 amendment §3: with mailboxes, each Agent's endpoint comes from its signed
	// record, keyed on its account. The dashboard stays the fallback for a provider
	// that never had a record. With no mailbox, the validator behaves as before.
	var records *networkvalidator.RecordReader
	mailboxes, err := endpointMailboxes()
	if err != nil {
		return err
	}
	if len(mailboxes) > 0 {
		genesisCtx, genesisCancel := context.WithTimeout(context.Background(), 30*time.Second)
		genesisHex, err := chain.BlockHash(genesisCtx, 0)
		genesisCancel()
		if err != nil {
			return fmt.Errorf("read the chain genesis for the endpoint records: %w", err)
		}
		genesisBytes, err := hex.DecodeString(strings.TrimPrefix(genesisHex, "0x"))
		if err != nil || len(genesisBytes) != 32 {
			return fmt.Errorf("the chain genesis %q is not a 32-byte hash", genesisHex)
		}
		var genesis [32]byte
		copy(genesis[:], genesisBytes)
		records = networkvalidator.NewRecordReader(mailboxes, genesis, allowPrivateEndpoints)
		// RR10b, HT2: one party alone gives no verdict unless the switch is set.
		parties := networkvalidator.DistinctParties(mailboxes)
		if os.Getenv("VALIDATOR_SINGLE_MAILBOX_VERDICTS") == "true" {
			records.AllowSingleMailboxVerdicts()
			fmt.Println("networkvalidator: VALIDATOR_SINGLE_MAILBOX_VERDICTS=true: one mailbox can give a \"no record\" or refused verdict (test setting)")
		} else if parties < 2 {
			fmt.Println("networkvalidator: WARNING the mailboxes count as one (same host, same CA key or same operator): no \"no record\" or refused verdict is given. Use mailboxes of two operators, each with its own CA, or set VALIDATOR_SINGLE_MAILBOX_VERDICTS=true for a test setting")
		}
		fmt.Printf("networkvalidator: endpoints from signed records (%d mailboxes, counting as %d); the dashboard only for providers with no record\n", len(mailboxes), parties)
	}

	// VALIDATOR_DASHBOARD_FALLBACK=off: a provider with no signed record ever held is
	// not dialed. The dashboard address is not pinned to a signed key and does not
	// count for K6. Off needs the mailboxes; on (the default) is the earlier behaviour.
	noDashboardFallback := false
	switch os.Getenv("VALIDATOR_DASHBOARD_FALLBACK") {
	case "", "on":
	case "off":
		if records == nil {
			return errors.New("VALIDATOR_DASHBOARD_FALLBACK=off needs mailboxes (VALIDATOR_CHAIN_SPEC_FILE or VALIDATOR_ENDPOINT_MAILBOXES): with no records, no provider could be dialed")
		}
		noDashboardFallback = true
		fmt.Println("networkvalidator: VALIDATOR_DASHBOARD_FALLBACK=off: only signed records are dialed")
	default:
		return errors.New("VALIDATOR_DASHBOARD_FALLBACK must be on or off")
	}

	challenger := networkvalidator.NewChallengeClient(networkvalidator.ChallengeClientConfig{
		NoDashboardFallback:   noDashboardFallback,
		Resolver:              resolver,
		ClientCertificate:     clientCert,
		AgentServerCAPool:     agentCAPool,
		AllowPrivateEndpoints: allowPrivateEndpoints,
		Records:               records,
	})

	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()

	roundSource := "runtime metadata"
	if roundLengthErr != nil {
		roundSource = fmt.Sprintf("fallback default (metadata read failed)")
	}
	fmt.Printf("networkvalidator: starting challenge loop (account=%x, round_length=%d blocks from %s, poll_interval=%s)\n", registrar.Account(), roundLength, roundSource, pollInterval)
	fmt.Println("networkvalidator: round derivation (round = finalized_block_number / round_length_blocks) is enforced by pallet-network-validator (ADR-047 §1, issue #240) -- see internal/networkvalidator/round.go")

	storage, err := startStorageChallenge(ctx, chain, registrar)
	if err != nil {
		return err
	}

	err = networkvalidator.Run(ctx, networkvalidator.LoopConfig{
		Chain:        chain,
		Registrar:    registrar,
		Challenger:   challenger,
		RoundLength:  roundLength,
		MinQuorum:    minQuorum,
		PollInterval: pollInterval,
		Storage:      storage,
	})
	if errors.Is(err, context.Canceled) {
		fmt.Println("networkvalidator: shutting down")
		return nil
	}
	return err
}

func usageError() error {
	return errors.New("usage: networkvalidator <register <stake> | status | mailboxes <chain-spec.json> | request-exit | withdraw | run | dispute <provider-hex> <round> <dimension> | expire-dispute <provider-hex> <round> <dimension> | rotate-key <new-key.pem> | authority <show|new-keys|replace-keys|report-double-vote> | governance <propose-scheduling|propose-verify|propose-adopt-authorities|propose-admit-authority|propose-remove-authority|propose-authority-operator|vote|execute|show> | propose-upgrade | approve-upgrade | reject-proposal | execute-upgrade | apply-upgrade>")
}

// chainRPCHTTPClient is the validator's client for the Substrate RPC. The
// timeout matters: without one, a connection that never answers blocks the
// validator's chain call for as long as the connection stays open.
func chainRPCHTTPClient() *http.Client {
	return &http.Client{Timeout: chainRPCTimeout}
}

const chainRPCTimeout = 10 * time.Second
