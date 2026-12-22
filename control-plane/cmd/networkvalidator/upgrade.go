package main

// A validator's own steps of a governed runtime upgrade (ADR-049), the way a
// chain that stopped finalizing is repaired. --finality-stalled signs from a
// recent best block, for use while the chain refuses calls signed from the
// finalized head. It is off unless passed
// (internal/blockchainbridge/recovery.go).
//
// An approval and an execution take the runtime file the validator built, and
// are refused unless the proposal authorizes exactly that code.

import (
	"context"
	"errors"
	"fmt"
	"os"
	"slices"
	"strconv"
	"time"

	"github.com/openinfra/network/internal/blockchainbridge"
)

const upgradeUsage = "usage: networkvalidator propose-upgrade <wasm> | approve-upgrade <proposal-id> <wasm> | reject-proposal <proposal-id> | execute-upgrade <proposal-id> <wasm> | apply-upgrade <wasm>, each with an optional --finality-stalled"

type upgradeCommand struct {
	name            string
	proposal        uint32
	codeFile        string
	finalityStalled bool
}

func parseUpgradeCommand(args []string) (upgradeCommand, error) {
	command := upgradeCommand{name: args[0]}
	rest := slices.DeleteFunc(slices.Clone(args[1:]), func(arg string) bool {
		if arg != "--finality-stalled" {
			return false
		}
		command.finalityStalled = true
		return true
	})
	takesID := command.name == "approve-upgrade" || command.name == "reject-proposal" || command.name == "execute-upgrade"
	takesCode := command.name != "reject-proposal"
	want := 0
	if takesID {
		want++
	}
	if takesCode {
		want++
	}
	if len(rest) != want {
		return upgradeCommand{}, errors.New(upgradeUsage)
	}
	if takesID {
		id, err := strconv.ParseUint(rest[0], 10, 32)
		if err != nil {
			return upgradeCommand{}, fmt.Errorf("parse proposal id: %w", err)
		}
		command.proposal, rest = uint32(id), rest[1:]
	}
	if takesCode {
		command.codeFile = rest[0]
	}
	return command, nil
}

func runUpgradeCommand(ctx context.Context, chain *blockchainbridge.RPCClient, registrar *blockchainbridge.Registrar, command upgradeCommand) error {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	var code []byte
	if command.codeFile != "" {
		var err error
		if code, err = os.ReadFile(command.codeFile); err != nil {
			return fmt.Errorf("read the runtime code: %w", err)
		}
		fmt.Printf("code hash: 0x%x\n", blockchainbridge.UpgradeCodeHash(code))
	}
	stalled := command.finalityStalled
	if command.name == "approve-upgrade" || command.name == "execute-upgrade" {
		proposal, found, err := blockchainbridge.ReadProposalNow(ctx, chain, command.proposal, stalled)
		if err != nil {
			return explainUpgradeError(command, err)
		}
		if !found {
			return fmt.Errorf("there is no live proposal %d", command.proposal)
		}
		if !blockchainbridge.ProposesUpgrade(proposal, code) {
			return fmt.Errorf("proposal %d does not authorize the code in %s: nothing was signed", command.proposal, command.codeFile)
		}
	}

	var included blockchainbridge.Included
	var err error
	switch command.name {
	case "propose-upgrade":
		var id uint32
		if id, included, err = registrar.ProposeUpgrade(ctx, blockchainbridge.UpgradeCodeHash(code), stalled); err == nil {
			fmt.Printf("proposal %d opened\n", id)
		}
	case "approve-upgrade", "reject-proposal":
		var proposal blockchainbridge.GovernanceProposal
		if proposal, included, err = registrar.VoteProposal(ctx, command.proposal, command.name == "approve-upgrade", stalled); err == nil {
			approve, reject := blockchainbridge.GovernanceVoteCounts(proposal)
			state := "still voting"
			if proposal.Approved {
				state = fmt.Sprintf("approved, executable from block %d until block %d", proposal.ExecutableAt, proposal.ExpiresAt)
			}
			fmt.Printf("proposal %d: %d approve, %d reject, %s\n", command.proposal, approve, reject, state)
		}
	case "execute-upgrade":
		var authorized [32]byte
		if authorized, included, err = registrar.ExecuteUpgradeProposal(ctx, command.proposal, stalled); err == nil {
			fmt.Printf("the chain now authorizes code 0x%x\n", authorized)
		}
	case "apply-upgrade":
		if included, err = registrar.ApplyUpgrade(ctx, code, stalled); err == nil {
			fmt.Println("runtime code replaced")
		}
	}
	if err != nil {
		return explainUpgradeError(command, err)
	}
	finality := "finalized"
	if !included.Final {
		finality = "NOT finalized: check it again once finality resumes"
	}
	fmt.Printf("%s in block %d (%s)\n", command.name, included.Block, finality)
	return nil
}

func explainUpgradeError(command upgradeCommand, err error) error {
	if errors.Is(err, blockchainbridge.ErrFinalityStalled) {
		return fmt.Errorf("%s: %w -- run again with --finality-stalled", command.name, err)
	}
	return fmt.Errorf("%s: %w", command.name, err)
}
