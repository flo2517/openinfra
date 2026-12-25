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

func TestAMissingEndpointRecordWaitsWithItsReason(t *testing.T) {
	var buf bytes.Buffer
	old := log.Writer()
	log.SetOutput(&buf)
	defer log.SetOutput(old)

	in := &OwnIntake{cfg: OwnIntakeConfig{
		LeasePort: func(context.Context, uint64) (uint16, bool, error) { return 0, false, nil },
	}}
	d := ownname.Declaration{Lease: 8, FullName: "shop.example.com"}
	code, msg := in.portCheck(context.Background(), d)
	if code != http.StatusAccepted || !strings.Contains(msg, "endpoint record is not verifiable yet") {
		t.Fatalf("a lease without its record: code %d, body %q; want 202 with the endpoint-record reason", code, msg)
	}
	if !strings.Contains(buf.String(), "own-domain declaration waiting for lease 8: its endpoint record is not verifiable yet") {
		t.Fatalf("the wait line is missing: %q", buf.String())
	}
}

// A signer picks any lease number before anything proves it is theirs: no number may take the place of
// another lease's waiting line.
func TestARefusalOfAnyLeaseNumberNeverHidesAWaitingLine(t *testing.T) {
	var buf bytes.Buffer
	old := log.Writer()
	log.SetOutput(&buf)
	defer log.SetOutput(old)

	in := &OwnIntake{}
	in.logRefusal("own-domain declaration", 8|1<<63, "the lease is not in the finalized state the gateway reads")
	in.logWait("own-domain declaration", 8, "its record is missing")
	if !strings.Contains(buf.String(), "waiting for lease 8: its record is missing") {
		t.Fatalf("the waiting line of lease 8 is hidden: %q", buf.String())
	}
}
