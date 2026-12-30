//go:build !e2e_no_signer_precheck

package main

import "github.com/openinfra/network/pkg/tenantclient"

// signerPrecheck is the pre-payment check of a signer policy (ADR-052 amendment 2): every normal build
// uses the real check. The e2e build (tag e2e_no_signer_precheck, see signer_precheck_e2e.go) replaces it
// so a suite can send an order that the Agent must refuse. No flag or environment variable reaches it.
var signerPrecheck = tenantclient.CheckSignerPolicy
