package workloadapi_test

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/openinfra/network/internal/workloadapi"
)

// givenUpVector is the Agent's give-up texts, shared with the Agent (protocol/testvectors/pull_given_up.json).
// The counted texts carry the marker "given up"; the busy ones do not.
type givenUpVector struct {
	Marker  string   `json:"marker"`
	Counted []string `json:"counted"`
	Busy    []string `json:"busy"`
}

// The Agent's give-up texts reach a retry as the message of an AGENT_DEPLOY_FAILED step. A counted text must set
// pull_given_up, and a busy one must not. A rewording on either side breaks this test, and the Agent's test that
// reads the same file.
func TestTheAgentsGivenUpTextsSetTheFlagTheSharedVectorNames(t *testing.T) {
	raw, err := os.ReadFile("../../../protocol/testvectors/pull_given_up.json")
	if err != nil {
		t.Fatal(err)
	}
	var vector givenUpVector
	if err := json.Unmarshal(raw, &vector); err != nil {
		t.Fatal(err)
	}
	if vector.Marker != "given up" {
		t.Fatalf("the marker in the shared vector is %q, but the retry SQL reads \"given up\"", vector.Marker)
	}
	ctx, pool := newCapacityTestPool(t)
	repository := workloadapi.NewPostgresRepository(pool)
	check := func(text string, want bool) {
		t.Helper()
		provider := uuid.NewString()
		insertProvider(t, ctx, pool, provider)
		id := placeWorkload(t, ctx, pool, insertOwner(t, ctx, pool), provider, "LEASED", "")
		item, err := repository.ClaimWork(ctx, "worker", time.Minute, workloadapi.ClaimScope{})
		if err != nil || item.WorkloadID != id {
			t.Fatalf("the deployment must be claimable, got %v (%v)", item.WorkloadID, err)
		}
		// An hour's delay keeps the earlier checks' deployments out of the next claim.
		if err := repository.RetryLater(ctx, item, "AGENT_DEPLOY_FAILED", text, time.Hour); err != nil {
			t.Fatal(err)
		}
		var flagged bool
		if err := pool.QueryRow(ctx, `SELECT pull_given_up FROM workloads WHERE workload_id=$1`, id).Scan(&flagged); err != nil {
			t.Fatal(err)
		}
		if flagged != want {
			t.Fatalf("the Agent's text %q sets pull_given_up=%v, want %v", text, flagged, want)
		}
	}
	for _, text := range vector.Counted {
		check(strings.ReplaceAll(text, "{workload}", uuid.NewString()), true)
	}
	for _, text := range vector.Busy {
		check(strings.ReplaceAll(text, "{workload}", uuid.NewString()), false)
	}
}
