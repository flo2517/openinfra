package main

// A validator's own governance steps on a public chain (ADR-049): propose, vote
// and execute ONE call, signed by this binary's own key file on this member's
// machine. The two calls a new network needs are on-chain scheduling on, and
// verifying a provider. The Control Plane's controlplane-admin tools refuse
// every non-dev chain on purpose, so this is where a public chain's proposals
// come from.
//
// Before anything is signed the command prints the chain's name and genesis,
// the signer's account, and the call (hex). It refuses a chain whose genesis is
// not the one given by --expect-genesis, and --dry-run prints and stops. No
// command takes several members' keys: each member runs it with their own.

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/openinfra/network/internal/blockchainbridge"
)

const governanceUsage = "usage: networkvalidator governance <propose-scheduling on|off | propose-verify <provider-hex> | propose-adopt-authorities <operator-hex>... | propose-admit-authority <operator-hex> <keys-hex> | propose-remove-authority <operator-hex> | propose-authority-operator <present-hex> <new-hex> | vote <proposal-id> approve|reject | execute <proposal-id> | show <proposal-id> [<provider-hex>]> --expect-genesis <0x hex> [--dry-run] [--again]"

// governanceOptions are the flags that go with the subcommand.
type governanceOptions struct {
	expectGenesis [32]byte
	dryRun        bool
	again         bool
}

// parseGovernanceFlags removes --expect-genesis, --dry-run and --again from
// args and returns the rest. --expect-genesis is required for every command
// that signs, so a chain is never signed for without a stated genesis.
func parseGovernanceFlags(args []string) (governanceOptions, []string, error) {
	var opts governanceOptions
	var rest []string
	haveGenesis := false
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "--dry-run":
			opts.dryRun = true
		case "--again":
			opts.again = true
		case "--expect-genesis":
			if i+1 >= len(args) {
				return opts, nil, errors.New("--expect-genesis needs the chain's genesis hash (0x + 64 hex digits)")
			}
			genesis, err := parseGenesisHex(args[i+1])
			if err != nil {
				return opts, nil, err
			}
			opts.expectGenesis, haveGenesis = genesis, true
			i++
		default:
			rest = append(rest, args[i])
		}
	}
	if !haveGenesis {
		return opts, nil, errors.New("--expect-genesis <0x hex> is required: the command refuses to sign for a chain whose genesis is not stated")
	}
	return opts, rest, nil
}

// parseGenesisHex accepts the genesis hash with or without a 0x prefix.
func parseGenesisHex(value string) ([32]byte, error) {
	var genesis [32]byte
	decoded, err := hex.DecodeString(strings.TrimPrefix(value, "0x"))
	if err != nil {
		return genesis, fmt.Errorf("%q is not valid hex: %w", value, err)
	}
	if len(decoded) != 32 {
		return genesis, fmt.Errorf("the genesis hash must be 32 bytes, got %d", len(decoded))
	}
	copy(genesis[:], decoded)
	return genesis, nil
}

// checkGenesis refuses a chain whose genesis is not the expected one.
func checkGenesis(got, want [32]byte) error {
	if got != want {
		return fmt.Errorf("refusing to sign: the chain's genesis is 0x%x, not the expected 0x%x; nothing was signed", got, want)
	}
	return nil
}

// checkExecutable refuses to execute a proposal outside its window at the
// finalized head: not approved, not yet executable, or expired.
func checkExecutable(p blockchainbridge.FinalizedProposal) error {
	if !p.Found {
		return errors.New("no such proposal at the finalized head")
	}
	if !p.Proposal.Approved {
		return errors.New("the proposal is still voting: it cannot be executed yet")
	}
	if p.Number < uint64(p.Proposal.ExecutableAt) {
		return fmt.Errorf("the proposal is executable from block %d; the finalized head is %d", p.Proposal.ExecutableAt, p.Number)
	}
	if p.Number >= uint64(p.Proposal.ExpiresAt) {
		return fmt.Errorf("the proposal expired at block %d", p.Proposal.ExpiresAt)
	}
	return nil
}

// runGovernance runs one governance subcommand. chain and registrar are the
// caller's; the signer is registrar's account.
func runGovernance(ctx context.Context, chain *blockchainbridge.RPCClient, registrar *blockchainbridge.Registrar, args []string) error {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	opts, rest, err := parseGovernanceFlags(args)
	if err != nil {
		return err
	}
	if len(rest) == 0 {
		return errors.New(governanceUsage)
	}
	genesis, err := chain.GenesisHash(ctx)
	if err != nil {
		return fmt.Errorf("read the chain's genesis: %w", err)
	}
	chainName, err := chain.SystemChain(ctx)
	if err != nil {
		return fmt.Errorf("read the chain's name: %w", err)
	}
	if err := checkGenesis(genesis, opts.expectGenesis); err != nil {
		return err
	}
	// The signature reads the genesis again: it must be this one there too.
	registrar.ExpectGenesis(opts.expectGenesis)
	signer := registrar.Account()
	fmt.Printf("chain: %s\ngenesis: 0x%x (checked)\nsigner: 0x%x (this member's own key)\n", chainName, genesis, signer)

	inner, isAuthority, err := authorityProposal(ctx, chain, genesis, rest)
	if err != nil {
		return err
	}
	if isAuthority {
		effect, err := describeEffect(ctx, chain, inner)
		if err != nil {
			return err
		}
		fmt.Printf("will propose %s\ncall: 0x%x\n", effect, inner)
		if opts.dryRun {
			return nil
		}
		id, included, err := registrar.ProposeGovernanceCall(ctx, inner, false, opts.again)
		if err != nil {
			return fmt.Errorf("%s: %w", rest[0], err)
		}
		return printIncluded(fmt.Sprintf("proposal %d opened", id), included)
	}

	switch rest[0] {
	case "propose-scheduling":
		if len(rest) != 2 || (rest[1] != "on" && rest[1] != "off") {
			return errors.New("usage: networkvalidator governance propose-scheduling on|off --expect-genesis <0x hex>")
		}
		inner := blockchainbridge.SetOnChainSchedulingCall(rest[1] == "on")
		fmt.Printf("will propose set_on_chain_scheduling(%s), call 0x%x\n", rest[1], inner)
		if opts.dryRun {
			return nil
		}
		id, included, err := registrar.ProposeGovernanceCall(ctx, inner, false, opts.again)
		if err != nil {
			return fmt.Errorf("propose set_on_chain_scheduling: %w", err)
		}
		return printIncluded(fmt.Sprintf("proposal %d opened", id), included)

	case "propose-verify":
		if len(rest) != 2 {
			return errors.New("usage: networkvalidator governance propose-verify <provider-hex> --expect-genesis <0x hex>")
		}
		provider, err := parseAccountHex(rest[1])
		if err != nil {
			return fmt.Errorf("parse provider: %w", err)
		}
		status, found, err := blockchainbridge.ReadFinalizedProviderStatus(ctx, chain, provider)
		if err != nil {
			return fmt.Errorf("read the provider's status: %w", err)
		}
		if !found {
			return errors.New("the provider has no record at the finalized head: it must register first")
		}
		if status != blockchainbridge.ProviderStatusRegistered {
			return fmt.Errorf("the provider is %s: only a Registered provider can be verified", blockchainbridge.ProviderStatusName(status))
		}
		inner := blockchainbridge.EncodeVerifyProviderCall(provider)
		fmt.Printf("will propose set_status(provider 0x%x, Verified), call 0x%x\n", provider, inner)
		if opts.dryRun {
			return nil
		}
		id, included, err := registrar.ProposeGovernanceCall(ctx, inner, false, opts.again)
		if err != nil {
			return fmt.Errorf("propose verify_provider: %w", err)
		}
		return printIncluded(fmt.Sprintf("proposal %d opened", id), included)

	case "vote":
		if len(rest) != 3 || (rest[2] != "approve" && rest[2] != "reject") {
			return errors.New("usage: networkvalidator governance vote <proposal-id> approve|reject --expect-genesis <0x hex>")
		}
		id, err := parseProposalID(rest[1])
		if err != nil {
			return err
		}
		p, err := blockchainbridge.ReadFinalizedProposal(ctx, chain, id)
		if err != nil {
			return fmt.Errorf("read proposal %d: %w", id, err)
		}
		if !p.Found {
			return fmt.Errorf("no proposal %d at the finalized head", id)
		}
		if p.Proposal.HasVoted(signer) {
			return fmt.Errorf("this member already voted on proposal %d", id)
		}
		effect, err := describeEffect(ctx, chain, p.Proposal.Call)
		if errors.Is(err, errUnknownCall) && rest[2] == "reject" {
			effect, err = "UNKNOWN to this tool; a rejection is still possible", nil
		}
		if errors.Is(err, errRefusedChange) && rest[2] == "reject" {
			effect, err = err.Error(), nil
		}
		if err != nil {
			return fmt.Errorf("proposal %d: %w", id, err)
		}
		fmt.Printf("proposal %d, proposed by 0x%x\neffect: %s\ncall: 0x%x\nwill vote %s\n", id, p.Proposal.Proposer, effect, p.Proposal.Call, rest[2])
		if opts.dryRun {
			return nil
		}
		proposal, included, err := registrar.VoteGovernanceProposal(ctx, id, p.Proposal.Call, rest[2] == "approve", false)
		if err != nil {
			return fmt.Errorf("vote on proposal %d: %w", id, err)
		}
		approve, reject := blockchainbridge.GovernanceVoteCounts(proposal)
		return printIncluded(fmt.Sprintf("proposal %d: %d approve, %d reject", id, approve, reject), included)

	case "execute":
		if len(rest) != 2 {
			return errors.New("usage: networkvalidator governance execute <proposal-id> --expect-genesis <0x hex>")
		}
		id, err := parseProposalID(rest[1])
		if err != nil {
			return err
		}
		p, err := blockchainbridge.ReadFinalizedProposal(ctx, chain, id)
		if err != nil {
			return fmt.Errorf("read proposal %d: %w", id, err)
		}
		if err := checkExecutable(p); err != nil {
			return fmt.Errorf("proposal %d: %w", id, err)
		}
		effect, err := describeEffect(ctx, chain, p.Proposal.Call)
		if err != nil {
			return fmt.Errorf("proposal %d: %w", id, err)
		}
		fmt.Printf("proposal %d, executable at block %d, finalized head %d\neffect: %s\ncall: 0x%x\nwill execute it\n", id, p.Proposal.ExecutableAt, p.Number, effect, p.Proposal.Call)
		if opts.dryRun {
			return nil
		}
		execution, err := registrar.ExecuteGovernanceProposalReport(ctx, id, p.Proposal.Call, false)
		if err != nil {
			return fmt.Errorf("execute proposal %d: %w", id, err)
		}
		if execution.RecordFound && execution.Outcome == blockchainbridge.GovernanceExecuted {
			return printIncluded(fmt.Sprintf("proposal %d executed, and the chain shows its effect", id), execution.Included)
		}
		// The result record is not kept any more, so only the state is known: say that, and not "executed".
		return printIncluded(fmt.Sprintf("proposal %d: the chain shows the voted state; its result record is no longer kept, so the execution is not confirmed", id), execution.Included)

	case "show":
		if len(rest) < 2 || len(rest) > 3 {
			return errors.New("usage: networkvalidator governance show <proposal-id> [<provider-hex>]")
		}
		id, err := parseProposalID(rest[1])
		if err != nil {
			return err
		}
		p, err := blockchainbridge.ReadFinalizedProposal(ctx, chain, id)
		if err != nil {
			return fmt.Errorf("read proposal %d: %w", id, err)
		}
		fmt.Printf("finalized head %d\n", p.Number)
		if !p.Found {
			fmt.Printf("proposal %d: not open at the finalized head (executed, expired or never proposed)\n", id)
		} else {
			approve, reject := blockchainbridge.GovernanceVoteCounts(p.Proposal)
			state := "still voting"
			if p.Proposal.Approved {
				state = fmt.Sprintf("approved, executable from block %d until block %d", p.Proposal.ExecutableAt, p.Proposal.ExpiresAt)
			}
			effect, err := describeEffect(ctx, chain, p.Proposal.Call)
			if err != nil {
				effect = err.Error()
			}
			fmt.Printf("proposal %d: %s\n  call 0x%x, %d approve, %d reject, %s\n", id, effect, p.Proposal.Call, approve, reject, state)
		}
		on, err := blockchainbridge.ReadOnChainSchedulingEnabled(ctx, chain)
		if err != nil {
			return fmt.Errorf("read the scheduling flag: %w", err)
		}
		fmt.Printf("on-chain scheduling enabled: %t\n", on.Enabled)
		if len(rest) == 3 {
			provider, err := parseAccountHex(rest[2])
			if err != nil {
				return fmt.Errorf("parse provider: %w", err)
			}
			status, found, err := blockchainbridge.ReadFinalizedProviderStatus(ctx, chain, provider)
			if err != nil {
				return fmt.Errorf("read the provider's status: %w", err)
			}
			if !found {
				fmt.Printf("provider 0x%x: no record\n", provider)
			} else {
				fmt.Printf("provider 0x%x: %s\n", provider, blockchainbridge.ProviderStatusName(status))
			}
		}
		return nil
	}
	return errors.New(governanceUsage)
}

// errUnknownCall: this tool cannot say what the call does.
var errUnknownCall = errors.New("this tool does not know what the call does, so it neither approves nor executes it")

// errRefusedChange: this member's own node contradicts the proposal.
var errRefusedChange = errors.New("this node's view of the chain is against it")

// describeEffect says what call does and, for a provider's status, what that
// status is now and whether the change can still succeed. A change of the chain
// authorities that this member's own node contradicts is an error.
func describeEffect(ctx context.Context, chain *blockchainbridge.RPCClient, call []byte) (string, error) {
	effect, err := blockchainbridge.DescribeGovernanceCall(call)
	if err != nil {
		return "", fmt.Errorf("%w: %w", errUnknownCall, err)
	}
	if proposal, ok := blockchainbridge.ParseAuthorityProposal(call); ok {
		if err := blockchainbridge.CheckAuthorityProposal(ctx, chain, proposal); err != nil {
			return "", fmt.Errorf("%s\n%w: %w", effect, errRefusedChange, err)
		}
		return effect, nil
	}
	provider, to, ok := blockchainbridge.GovernanceCallProvider(call)
	if !ok {
		return effect, nil
	}
	from, found, err := blockchainbridge.ReadFinalizedProviderStatus(ctx, chain, provider)
	if err != nil {
		return "", fmt.Errorf("read the provider's status: %w", err)
	}
	if !found {
		return effect + "\nWARNING: this provider has no record, so the call would fail", nil
	}
	effect += "\nthe provider is now: " + blockchainbridge.ProviderStatusName(from)
	if !blockchainbridge.StatusChangeIsValid(from, to) {
		effect += "\nWARNING: from that status the call would fail"
	}
	return effect, nil
}

// parseProposalID reads a proposal id as the chain numbers it (u32).
func parseProposalID(value string) (uint32, error) {
	id, err := strconv.ParseUint(value, 10, 32)
	if err != nil {
		return 0, fmt.Errorf("parse proposal id: %w", err)
	}
	return uint32(id), nil
}

// printIncluded reports where a submitted call landed.
func printIncluded(what string, included blockchainbridge.Included) error {
	finality := "finalized"
	if !included.Final {
		finality = "NOT finalized yet: check it again once finality resumes"
	}
	fmt.Printf("%s, in block %d (%s)\n", what, included.Block, finality)
	return nil
}
