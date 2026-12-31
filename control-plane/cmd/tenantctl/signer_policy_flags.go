package main

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/openinfra/network/pkg/tenantclient"
	agentv1 "github.com/openinfra/network/protocol/generated/go/agent/v1"
)

// signerPolicyFromFlags reads the signer policy flags of submit. With none set it returns nil: the spec runs
// as today. With a policy set, it checks it before anything is paid (ADR-052 amendment 2): the tenant's
// image key must be a named signer, and the provider of --provider-account must be shown to enforce, by its
// statements under its registered key and the given genesis. The chain chooses the provider of the lease, so
// the returned function makes the same check of the provider it chose, before the spec is delivered.
func signerPolicyFromFlags(ctx context.Context, client *tenantclient.Client, genesis [32]byte, mode, keyIDs, provider, mailboxes string,
	signatures []*agentv1.ImageSignature) (*agentv1.ImageSignerPolicy, func(context.Context, [32]byte) error, error) {
	if mode == "" && keyIDs == "" && provider == "" && mailboxes == "" {
		return nil, nil, nil
	}
	if mode == "" || keyIDs == "" || provider == "" || mailboxes == "" {
		return nil, nil, errors.New("a signer policy needs --signer-mode, --signer-key-ids, --provider-account and --signer-statement-mailboxes together")
	}
	if len(signatures) == 0 {
		return nil, nil, errors.New("a signer policy needs --image-key: the spec must carry the tenant's signature")
	}
	var ids [][32]byte
	for _, raw := range strings.Split(keyIDs, ",") {
		id, err := hex32(strings.TrimSpace(raw))
		if err != nil {
			return nil, nil, fmt.Errorf("--signer-key-ids: %w", err)
		}
		ids = append(ids, id)
	}
	policy, err := tenantclient.BuildSignerPolicy(mode, ids)
	if err != nil {
		return nil, nil, err
	}
	named, err := hex32(provider)
	if err != nil {
		return nil, nil, fmt.Errorf("--provider-account: %w", err)
	}
	var names []string
	for _, m := range strings.Split(mailboxes, ",") {
		if m = strings.TrimSpace(m); m != "" {
			names = append(names, m)
		}
	}
	httpc := &http.Client{Timeout: 10 * time.Second}
	tenantKey := tenantclient.TenantSignerKeyID(signatures[0].PublisherPublicKey)
	check := func(ctx context.Context, account [32]byte) error {
		providerKey, found, err := client.ProviderEd25519(ctx, account)
		if err != nil {
			return fmt.Errorf("read the provider's key from the chain: %w", err)
		}
		if !found {
			return fmt.Errorf("%w: the provider is not registered on this chain", tenantclient.ErrNotEnforcing)
		}
		unanswered, err := signerPrecheck(ctx, httpc, policy, tenantKey, providerKey, account, genesis, names, uint64(time.Now().Unix()))
		if err != nil {
			return err
		}
		if len(unanswered) > 0 {
			fmt.Fprintf(os.Stderr, "signer statement: a majority of the mailboxes enforce; these did not answer with a valid statement: %s\n", strings.Join(unanswered, ", "))
		}
		return nil
	}
	if err := check(ctx, named); err != nil {
		return nil, nil, err
	}
	return policy, func(ctx context.Context, chosen [32]byte) error {
		if chosen == named {
			return nil
		}
		return check(ctx, chosen)
	}, nil
}

// refusedLeaseMoney says what a customer whose lease went to a refused provider gets back, and how.
func refusedLeaseMoney(leaseID uint64) string {
	return fmt.Sprintf("Do not fund the escrow of lease %d: the lease stays pending and its workload does not start. "+
		"`tenantctl stop --wallet <seed> --chain <rpc> --lease-id %d` ends it at any time and returns an escrow in the same call; "+
		"from 200 blocks after the lease was scheduled (about 10 minutes) it returns the whole deposit too, and earlier the base deposit is burned. "+
		"An abandon returns the deposit but does not close a funded escrow: ask for it with `tenantctl escrow refund`. "+
		"The transaction fees are never returned.",
		leaseID, leaseID)
}

// signerRefusalMoney adds the way to try the same order again once the provider enforces the signer policy.
func signerRefusalMoney(leaseID uint64, workload string) string {
	return refusedLeaseMoney(leaseID) + fmt.Sprintf(" If the provider may enforce by now, run again with --workload-id %s and the same flags: nothing is paid twice.", workload)
}
