package main

import (
	"errors"
	"fmt"
	"os"

	"github.com/openinfra/network/internal/networkvalidator"
)

// endpointMailboxes returns the mailboxes the endpoint records are read from: the
// network's published list, from the chain spec file named by
// VALIDATOR_CHAIN_SPEC_FILE, or this operator's own list, which replaces it (ADR-013
// Amendment 2). The list is never asked of the node: the genesis hash does not cover
// it, so another party's node could name its own mailboxes.
func endpointMailboxes() ([]networkvalidator.Mailbox, error) {
	// RR9f: https is the mailbox transport; http only for a dev run.
	allowHTTP := os.Getenv("VALIDATOR_ALLOW_HTTP_MAILBOXES") == "true"
	if allowHTTP {
		fmt.Println("networkvalidator: VALIDATOR_ALLOW_HTTP_MAILBOXES=true: mailboxes may be plain http, and anyone on the path can answer \"no record\" for them (dev only)")
	}
	var published *networkvalidator.NetworkMailboxes
	if path := os.Getenv("VALIDATOR_CHAIN_SPEC_FILE"); path != "" {
		var err error
		if published, err = networkvalidator.NetworkMailboxesFromSpec(path); err != nil {
			return nil, fmt.Errorf("VALIDATOR_CHAIN_SPEC_FILE: %w", err)
		}
		if published == nil {
			fmt.Println("networkvalidator: the chain spec publishes no mailbox list")
		} else {
			fmt.Printf("networkvalidator: the chain spec publishes %d mailboxes, list hash %x\n", len(published.Mailboxes), published.Hash)
		}
	}
	if urls := os.Getenv("VALIDATOR_ENDPOINT_MAILBOXES"); urls != "" {
		own, err := networkvalidator.ConfiguredMailboxes(urls, os.Getenv("VALIDATOR_ENDPOINT_MAILBOX_CA_FILE"), allowHTTP)
		if err != nil {
			return nil, err
		}
		if published != nil {
			fmt.Fprintln(os.Stderr, "networkvalidator: WARNING VALIDATOR_ENDPOINT_MAILBOXES replaces the network's published mailbox list")
			if !networkvalidator.SharesAMailbox(own, published.Mailboxes) {
				fmt.Fprintln(os.Stderr, "networkvalidator: ERROR none of these mailboxes is on the published list: providers that follow it have no record here and would be scored failed")
			}
		}
		return own, nil
	}
	if published == nil {
		return nil, nil
	}
	return published.Mailboxes, nil
}

// printMailboxes checks the published list of a chain spec file and prints it, so an
// operator can compare its hash before a restart.
func printMailboxes(args []string) error {
	if len(args) != 1 {
		return errors.New("usage: networkvalidator mailboxes <chain-spec.json>")
	}
	list, err := networkvalidator.NetworkMailboxesFromSpec(args[0])
	if err != nil {
		return err
	}
	if list == nil {
		return errors.New("the chain spec publishes no mailbox list")
	}
	for _, mailbox := range list.Mailboxes {
		fmt.Printf("%s (%s)\n", mailbox, mailbox.Operator())
	}
	fmt.Printf("%d mailboxes, counting as %d; list hash %x\n", len(list.Mailboxes), networkvalidator.DistinctParties(list.Mailboxes), list.Hash)
	return nil
}
