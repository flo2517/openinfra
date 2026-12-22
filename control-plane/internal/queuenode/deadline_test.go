package queuenode

import (
	"errors"
	"testing"

	"google.golang.org/grpc/codes"

	queuev1 "github.com/openinfra/network/protocol/generated/go/queue/v1"
)

// ADR-060 Amendment 4: an Append at or past the entry's deadline is refused.
func TestAppendAtItsDeadlineRefused(t *testing.T) {
	f := newFixture(t)
	f.start(t)
	req, _ := f.appendReq(t, 1, [32]byte{}, []byte("ct")) // deadline 1000
	f.height = 1000
	f.start(t)
	err := f.signed(t, PathAppend, req, &queuev1.AppendResponse{}, f.caller, 7)
	wantCode(t, err, codes.FailedPrecondition, "append at the deadline")
}

// An unreadable height refuses the Append.
func TestAppendWithUnreadableHeightRefused(t *testing.T) {
	f := newFixture(t)
	f.heightErr = errors.New("rpc down")
	f.start(t)
	req, _ := f.appendReq(t, 1, [32]byte{}, []byte("ct"))
	err := f.signed(t, PathAppend, req, &queuev1.AppendResponse{}, f.caller, 7)
	wantCode(t, err, codes.Unavailable, "append with an unreadable height")
}
