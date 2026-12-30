//go:build !e2e_no_signer_precheck

package main

import (
	"context"
	"errors"
	"testing"

	"github.com/openinfra/network/pkg/tenantclient"
	agentv1 "github.com/openinfra/network/protocol/generated/go/agent/v1"
)

// The default build runs the real pre-payment check: with no mailbox to read a statement from, it refuses.
func TestTheDefaultBuildRunsTheRealSignerCheck(t *testing.T) {
	policy := &agentv1.ImageSignerPolicy{Mode: agentv1.ImageSignerPolicy_MODE_ANY, SignerKeyIds: [][]byte{make([]byte, 32)}}
	var tenant [32]byte
	copy(tenant[:], policy.SignerKeyIds[0])
	_, err := signerPrecheck(context.Background(), nil, policy, tenant, [32]byte{}, [32]byte{}, [32]byte{}, nil, 1)
	if !errors.Is(err, tenantclient.ErrNotEnforcing) {
		t.Fatalf("the default build must run the real check, got %v", err)
	}
}
