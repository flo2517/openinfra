package main

import (
	"context"
	"fmt"
	"net/http"
	"time"

	"github.com/openinfra/network/internal/blockchainbridge"
	"github.com/openinfra/network/internal/storagerecord"
	"github.com/openinfra/network/pkg/tenantclient"
)

// checkLogNodeCount refuses a --logs submit before anything is paid when the storage directory cannot give a grant
// its nodes. The provider's own node is not known before the lease, so it is not set aside here: the count is a lower
// bound, and the grant's choice of nodes still applies after placement.
func checkLogNodeCount(records []storagerecord.Record) error {
	if _, err := chooseLogNodes(records, [32]byte{}, maxLogNodes); err != nil {
		return fmt.Errorf("%w (refused before paying)", err)
	}
	return nil
}

// logsNodeCheck reads the storage directory from the chain and checks its node count, before anything is paid.
func logsNodeCheck(ctx context.Context, chain string, pin genesisOptions, mailboxes, mailboxCA string, allowHTTP bool) error {
	endpoints, err := tenantclient.ParseEndpoints(chain)
	if err != nil {
		return fmt.Errorf("%w (refused before paying)", err)
	}
	rpc, err := blockchainbridge.NewRPCClient(endpoints[0], &http.Client{Timeout: 15 * time.Second})
	if err != nil {
		return fmt.Errorf("%w (refused before paying)", err)
	}
	directory, err := directoryFor(ctx, rpc, objectFlags{mailboxes: mailboxes, mailboxCA: mailboxCA, allowHTTP: allowHTTP}, pin)
	if err != nil {
		return fmt.Errorf("%w (refused before paying)", err)
	}
	listing, err := directory.List(ctx)
	if err != nil {
		return fmt.Errorf("read the storage nodes: %w (refused before paying)", err)
	}
	return checkLogNodeCount(listing.Records)
}
