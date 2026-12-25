package queuenode

import (
	"testing"

	queuev1 "github.com/openinfra/network/protocol/generated/go/queue/v1"
	"google.golang.org/grpc/codes"
)

// QG164: a replica that cannot tell whether it holds a sequence says so as an error. "Not held" from it
// would count toward the end of the chain, so three such replicas would end a repair quietly.
func TestRepairAnswerIsAnErrorWhenTheReplicaCannotSign(t *testing.T) {
	f, set, _ := repairFixture(t)
	var challenge [32]byte
	f.node.cfg.Signer = nil
	var resp queuev1.RepairAnswerResponse
	err := f.signed(t, PathRepairAnswer, f.answerReq(1, challenge, set), &resp, f.repairKey, 7)
	wantCode(t, err, codes.Unavailable, "a replica with no signer")
	if resp.Found || resp.Expired {
		t.Fatalf("an unsigned replica said something about the sequence: found=%v expired=%v", resp.Found, resp.Expired)
	}
}
