package main

import (
	"context"
	"fmt"

	"github.com/openinfra/network/internal/tenantdbkeys"
	"github.com/openinfra/network/pkg/tenantclient"
)

// databaseRecordHeld reports whether a database's epoch record still exists at the finalized head. The record is
// the customer's, so it is read under the customer's account.
func databaseRecordHeld(ctx context.Context, client *tenantclient.Client, dir string) (bool, error) {
	groupID, err := tenantdbkeys.ReadGroupID(dir)
	if err != nil {
		return false, err
	}
	genesis, err := client.GenesisHash(ctx)
	if err != nil {
		return false, err
	}
	resource := tenantdbkeys.DatabaseResourceID(genesis, groupID)
	_, held, err := tenantclient.ReadEpochRecord(ctx, tenantclient.EpochChain(client), client.Account(), resource)
	return held, err
}

// databaseHoldNotice tells the customer that a database's deposit is still held, with the exact command that returns
// it. It is empty when no record is held, so stop and abandon print nothing for a plain lease.
func databaseHoldNotice(held bool, dir, wallet, chain string, leaseID uint64) string {
	if !held {
		return ""
	}
	return fmt.Sprintf("the database's deposit (10 units) is still held: its record is not removed. "+
		"It comes back only with: tenantctl database remove-record --dir %s --wallet %s --chain %s --lease-id %d",
		dir, wallet, chain, leaseID)
}
