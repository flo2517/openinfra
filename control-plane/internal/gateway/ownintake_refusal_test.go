package gateway

import (
	"bytes"
	"context"
	"log"
	"net/http"
	"strings"
	"testing"

	"github.com/openinfra/network/internal/ownname"
)

// A lease the gateway does not see at its finalized head is refused with 409, and the log says why,
// so a refused declaration can be told apart from the other 409s of the same path.
func TestALeaseNotSeenAtTheHeadIsRefusedWithItsReason(t *testing.T) {
	var buf bytes.Buffer
	old := log.Writer()
	log.SetOutput(&buf)
	defer log.SetOutput(old)

	in := &OwnIntake{cfg: OwnIntakeConfig{
		Gateway: [32]byte{0x77}, OwnGenesis: [32]byte{0x11},
		Leases: ownFakeLeases{found: false},
	}}
	d := ownname.Declaration{Lease: 7, Genesis: [32]byte{0x11}, Gateway: [32]byte{0x77}}
	_, code, why := in.leaseCheck(context.Background(), d, 100)
	if code != http.StatusConflict || !strings.Contains(why, "not in the finalized state") {
		t.Fatalf("a lease not seen: code %d, reason %q; want 409 with the finalized-state reason", code, why)
	}
	in.logRefusal("own-domain declaration", 7, why)
	if !strings.Contains(buf.String(), "own-domain declaration refused for lease 7: the lease is not in the finalized state") {
		t.Fatalf("the refusal line is missing: %q", buf.String())
	}
}
