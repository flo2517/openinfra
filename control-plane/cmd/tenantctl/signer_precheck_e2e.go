//go:build e2e_no_signer_precheck

package main

import (
	"context"
	"fmt"
	"net/http"
	"os"

	agentv1 "github.com/openinfra/network/protocol/generated/go/agent/v1"
)

// signerPrecheck in the e2e build: the pre-payment check is skipped, so the Agent is the only check. This
// file is compiled only with the tag e2e_no_signer_precheck, which no release or Docker build passes.
var signerPrecheck = func(ctx context.Context, httpc *http.Client, policy *agentv1.ImageSignerPolicy,
	tenantKeyID [32]byte, providerKey, account, genesis [32]byte, mailboxes []string, now uint64) ([]string, error) {
	fmt.Fprintln(os.Stderr, "WARNING: a test build of tenantctl: the image signer check before payment is OFF. Never give this binary to a customer.")
	return nil, nil
}
