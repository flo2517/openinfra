package blockchainbridge

import (
	"context"
	"encoding/hex"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/openinfra/network/internal/tenantcall"
)

// TestK9WiringAgainstALiveNode reads one lease at the finalized head from a
// running node and logs the three answers. It runs only when
// OPENINFRA_K9_WIRING_RPC names a node and OPENINFRA_K9_WIRING_LEASE a lease.
// OPENINFRA_K9_WIRING_BRIDGE (hex, optional) is the configured bridge account.
func TestK9WiringAgainstALiveNode(t *testing.T) {
	endpoint := os.Getenv("OPENINFRA_K9_WIRING_RPC")
	if endpoint == "" {
		t.Skip("OPENINFRA_K9_WIRING_RPC is not set")
	}
	lease, err := strconv.ParseUint(os.Getenv("OPENINFRA_K9_WIRING_LEASE"), 10, 64)
	if err != nil {
		t.Fatalf("OPENINFRA_K9_WIRING_LEASE: %v", err)
	}
	var bridge tenantcall.Account
	if raw := os.Getenv("OPENINFRA_K9_WIRING_BRIDGE"); raw != "" {
		b, err := hex.DecodeString(strings.TrimPrefix(raw, "0x"))
		if err != nil || len(b) != 32 {
			t.Fatalf("OPENINFRA_K9_WIRING_BRIDGE must be 32 bytes of hex")
		}
		copy(bridge[:], b)
	}
	client, err := NewRPCClient(endpoint, nil)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	head, err := client.FinalizedHead(ctx)
	if err != nil {
		t.Fatal(err)
	}
	reading, err := client.ReadTenantRequested(ctx, lease, head, bridge)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("K9WIRING lease=%d anchor=%s scheduled_at=%d scope=%d answer=%d state=%d", lease, head, reading.ScheduledAt, reading.Scope, reading.Answer, reading.Lease.State)
	// OPENINFRA_K9_WIRING_EXPECT=holds makes any other answer fail the test, so a
	// suite that runs this check fails with it. A lease the tenant stopped itself
	// must read holds and tenant-signed.
	// OPENINFRA_K9_WIRING_EXPECT=not-verified is for a lease that was never
	// completed: its answer must not hold.
	if os.Getenv("OPENINFRA_K9_WIRING_EXPECT") == "not-verified" {
		if reading.Answer != tenantcall.AnswerNotVerified {
			t.Fatalf("K9 wiring: lease %d answer %d, expected not verified", lease, reading.Answer)
		}
	}
	if os.Getenv("OPENINFRA_K9_WIRING_EXPECT") == "holds" {
		if reading.Answer != tenantcall.AnswerHolds {
			t.Fatalf("K9 wiring: lease %d answer %d, expected holds", lease, reading.Answer)
		}
		if reading.Scope != tenantcall.ScopeTenantSigned {
			t.Fatalf("K9 wiring: lease %d scope %d, expected tenant-signed", lease, reading.Scope)
		}
	}
}
