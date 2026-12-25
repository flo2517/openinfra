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
// image key must be a named signer, and the provider must be shown to enforce, by a valid statement from
// every mailbox listed, under the provider's registered key and the chain's genesis.
func signerPolicyFromFlags(ctx context.Context, client *tenantclient.Client, mode, keyIDs, provider, mailboxes string,
	signatures []*agentv1.ImageSignature) (*agentv1.ImageSignerPolicy, error) {
	if mode == "" && keyIDs == "" && provider == "" && mailboxes == "" {
		return nil, nil
	}
	if mode == "" || keyIDs == "" || provider == "" || mailboxes == "" {
		return nil, errors.New("a signer policy needs --signer-mode, --signer-key-ids, --provider-account and --signer-statement-mailboxes together")
	}
	if len(signatures) == 0 {
		return nil, errors.New("a signer policy needs --image-key: the spec must carry the tenant's signature")
	}
	var ids [][32]byte
	for _, raw := range strings.Split(keyIDs, ",") {
		id, err := hex32(strings.TrimSpace(raw))
		if err != nil {
			return nil, fmt.Errorf("--signer-key-ids: %w", err)
		}
		ids = append(ids, id)
	}
	policy, err := tenantclient.BuildSignerPolicy(mode, ids)
	if err != nil {
		return nil, err
	}
	account, err := hex32(provider)
	if err != nil {
		return nil, fmt.Errorf("--provider-account: %w", err)
	}
	providerKey, found, err := client.ProviderEd25519(ctx, account)
	if err != nil {
		return nil, fmt.Errorf("read the provider's key from the chain: %w", err)
	}
	if !found {
		return nil, fmt.Errorf("%w: the provider is not registered on this chain", tenantclient.ErrNotEnforcing)
	}
	genesis, err := client.GenesisHash(ctx)
	if err != nil {
		return nil, err
	}
	var names []string
	for _, m := range strings.Split(mailboxes, ",") {
		if m = strings.TrimSpace(m); m != "" {
			names = append(names, m)
		}
	}
	httpc := &http.Client{Timeout: 10 * time.Second}
	tenantKey := tenantclient.TenantSignerKeyID(signatures[0].PublisherPublicKey)
	now := uint64(time.Now().Unix())
	unanswered, err := tenantclient.CheckSignerPolicy(ctx, httpc, policy, tenantKey, providerKey, account, genesis, names, now)
	if err != nil {
		return nil, err
	}
	if len(unanswered) > 0 {
		fmt.Fprintf(os.Stderr, "signer statement: a majority of the mailboxes enforce; these did not answer with a valid statement: %s\n", strings.Join(unanswered, ", "))
	}
	return policy, nil
}
