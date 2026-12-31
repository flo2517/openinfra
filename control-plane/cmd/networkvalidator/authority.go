package main

// The commands of a chain authority's operator (ADR-085). `new-keys` runs next
// to the node and holds no key of its own; `replace-keys` runs where the
// operator's key is, which is not the server.

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/openinfra/network/internal/blockchainbridge"
)

const authorityUsage = "usage: networkvalidator authority <show | new-keys <operator-hex> | replace-keys <keys-hex> --expect-genesis <0x hex> [--dry-run] | report-double-vote <proof-hex> --expect-genesis <0x hex> [--dry-run]>"

// authorityReads runs the commands that sign nothing. done is false for the
// others, which need the operator's key.
func authorityReads(ctx context.Context, chain *blockchainbridge.RPCClient, args []string) (done bool, err error) {
	ctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	switch {
	case len(args) == 1 && args[0] == "show":
		return true, showAuthorities(ctx, chain)
	case len(args) == 2 && args[0] == "new-keys":
		operator, err := parseAccountHex(args[1])
		if err != nil {
			return true, fmt.Errorf("parse operator: %w", err)
		}
		keys, err := blockchainbridge.MakeAuthorityKeys(ctx, chain, operator)
		if err != nil {
			return true, fmt.Errorf("make the keys (the node answers this on its private RPC port only): %w", err)
		}
		genesis, err := chain.GenesisHash(ctx)
		if err != nil {
			return true, fmt.Errorf("read the chain's genesis: %w", err)
		}
		if err := blockchainbridge.CheckAuthorityKeys(keys, genesis, operator); err != nil {
			return true, err
		}
		fmt.Printf("the node made two keys and holds them in its keystore\nblock key: 0x%x\nfinality key: 0x%x\n0x%x\n", keys.Aura, keys.Grandpa, keys.Bytes())
		return true, nil
	case len(args) > 0 && (args[0] == "replace-keys" || args[0] == "report-double-vote"):
		return false, nil
	}
	return true, errors.New(authorityUsage)
}

func showAuthorities(ctx context.Context, chain *blockchainbridge.RPCClient) error {
	state, err := blockchainbridge.ReadFinalizedAuthorities(ctx, chain)
	if err != nil {
		return fmt.Errorf("read the authorities: %w", err)
	}
	if len(state.Places) == 0 {
		fmt.Println("governance has not adopted the authorities; the chain's own lists, in order:")
		for i := range min(len(state.AuraKeys), len(state.GrandpaKeys)) {
			fmt.Printf("%d: block key 0x%x, finality key 0x%x\n", i+1, state.AuraKeys[i], state.GrandpaKeys[i])
		}
	}
	for _, place := range state.Places {
		fmt.Printf("operator 0x%x: block key 0x%x, finality key 0x%x, set at block %d\n", place.Operator, place.Aura, place.Grandpa, place.KeysSince)
	}
	fmt.Printf("list of voters number %d on chain\n", state.SetID)
	number, err := blockchainbridge.VoterListNumber(ctx, chain)
	if err != nil {
		return err
	}
	fmt.Printf("list of voters number %d on this node\n", number)
	if number != state.SetID {
		fmt.Println("WARNING: they differ while a change waits for finality. If they stay so, governance has to adopt the authorities again")
	}
	return nil
}

// runAuthority runs the two commands that registrar's account signs.
func runAuthority(ctx context.Context, chain *blockchainbridge.RPCClient, registrar *blockchainbridge.Registrar, args []string) error {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	opts, rest, err := parseGovernanceFlags(args)
	if err != nil {
		return err
	}
	if len(rest) != 2 || opts.again {
		return errors.New(authorityUsage)
	}
	value, err := hex.DecodeString(strings.TrimPrefix(rest[1], "0x"))
	if err != nil {
		return fmt.Errorf("the last argument is not hex: %w", err)
	}
	genesis, err := chain.GenesisHash(ctx)
	if err != nil {
		return fmt.Errorf("read the chain's genesis: %w", err)
	}
	if err := checkGenesis(genesis, opts.expectGenesis); err != nil {
		return err
	}
	registrar.ExpectGenesis(opts.expectGenesis)
	signer := registrar.Account()
	fmt.Printf("genesis: 0x%x (checked)\nsigner: 0x%x\n", genesis, signer)

	if rest[0] == "report-double-vote" {
		proof, err := blockchainbridge.ParseDoubleVote(value)
		if err != nil {
			return err
		}
		fmt.Printf("will report a double vote of 0x%x in round %d of list %d\n", proof.Voter(), proof.Round(), proof.SetID())
		if opts.dryRun {
			return nil
		}
		included, err := registrar.ReportDoubleVote(ctx, proof)
		if err != nil {
			return fmt.Errorf("report the double vote: %w", err)
		}
		return printIncluded("the chain took the proof; `authority show` says whether the place is gone", included)
	}

	keys, err := blockchainbridge.ParseAuthorityKeys(value)
	if err != nil {
		return err
	}
	if err := blockchainbridge.CheckAuthorityKeys(keys, genesis, signer); err != nil {
		return err
	}
	fmt.Printf("will give this operator's authority block key 0x%x and finality key 0x%x\n", keys.Aura, keys.Grandpa)
	if opts.dryRun {
		return nil
	}
	included, err := registrar.ReplaceAuthorityKeys(ctx, keys)
	if err != nil {
		return fmt.Errorf("replace the keys: %w", err)
	}
	fmt.Println("leave the node running: the old keys vote until the change is finalized. Erase them once `authority show` gives the same list number twice")
	return printIncluded("the keys are replaced", included)
}

// authorityProposal builds the inner call of a governance proposal about the
// chain authorities. ok is false for another subcommand.
func authorityProposal(ctx context.Context, chain *blockchainbridge.RPCClient, genesis [32]byte, args []string) (call []byte, ok bool, err error) {
	var accounts [][32]byte
	count := len(args) - 1
	if args[0] == "propose-admit-authority" {
		count = 1
	}
	parse := func() error {
		for _, value := range args[1 : 1+count] {
			account, err := parseAccountHex(value)
			if err != nil {
				return fmt.Errorf("parse operator: %w", err)
			}
			accounts = append(accounts, account)
		}
		return nil
	}
	switch args[0] {
	case "propose-adopt-authorities":
		if err := parse(); err != nil {
			return nil, true, err
		}
		state, err := blockchainbridge.ReadFinalizedAuthorities(ctx, chain)
		if err != nil {
			return nil, true, fmt.Errorf("read the authorities: %w", err)
		}
		number, err := blockchainbridge.VoterListNumber(ctx, chain)
		if err != nil {
			return nil, true, err
		}
		call, err = blockchainbridge.AdoptAuthoritiesCall(state, accounts, number)
		return call, true, err
	case "propose-admit-authority":
		if len(args) != 3 {
			return nil, true, errors.New("usage: networkvalidator governance propose-admit-authority <operator-hex> <keys-hex from authority new-keys>")
		}
		if err := parse(); err != nil {
			return nil, true, err
		}
		value, err := hex.DecodeString(strings.TrimPrefix(args[2], "0x"))
		if err != nil {
			return nil, true, fmt.Errorf("the keys are not hex: %w", err)
		}
		keys, err := blockchainbridge.ParseAuthorityKeys(value)
		if err != nil {
			return nil, true, err
		}
		if err := blockchainbridge.CheckAuthorityKeys(keys, genesis, accounts[0]); err != nil {
			return nil, true, err
		}
		return blockchainbridge.AdmitAuthorityCall(accounts[0], keys), true, nil
	case "propose-remove-authority":
		if len(args) != 2 {
			return nil, true, errors.New("usage: networkvalidator governance propose-remove-authority <operator-hex>")
		}
		if err := parse(); err != nil {
			return nil, true, err
		}
		return blockchainbridge.RemoveAuthorityCall(accounts[0]), true, nil
	case "propose-authority-operator":
		if len(args) != 3 {
			return nil, true, errors.New("usage: networkvalidator governance propose-authority-operator <present-operator-hex> <new-operator-hex>")
		}
		if err := parse(); err != nil {
			return nil, true, err
		}
		return blockchainbridge.SetAuthorityOperatorCall(accounts[0], accounts[1]), true, nil
	}
	return nil, false, nil
}
