package blockchainbridge

import (
	"errors"
	"strings"
	"testing"
)

// The execution's report follows what the chain recorded, never only the state.
func TestAnExecutionIsReportedByItsRecordNotByTheStateAlone(t *testing.T) {
	included := Included{Block: 42}
	cases := map[string]struct {
		execution GovernanceExecution
		wantErr   error
		wantText  string
	}{
		"executed and the state holds": {
			GovernanceExecution{Included: included, RecordFound: true, Outcome: GovernanceExecuted, StateHolds: true}, nil, "",
		},
		"executed but the state does not hold": {
			GovernanceExecution{Included: included, RecordFound: true, Outcome: GovernanceExecuted, StateHolds: false}, errEffectMissing, "",
		},
		"failed, and the state already holds": {
			GovernanceExecution{Included: included, RecordFound: true, Outcome: GovernanceFailed, StateHolds: true}, errCallFailed, "already holds",
		},
		"failed, and the state does not hold": {
			GovernanceExecution{Included: included, RecordFound: true, Outcome: GovernanceFailed, StateHolds: false}, errCallFailed, "does not hold",
		},
		"expired is not an execution": {
			GovernanceExecution{Included: included, RecordFound: true, Outcome: GovernanceExpired, StateHolds: true}, errNotExecuted, "the record says expired",
		},
		"no record, and the state holds: the voted state, not an execution": {
			GovernanceExecution{Included: included, RecordFound: false, StateHolds: true}, nil, "",
		},
		"no record, and the state does not hold": {
			GovernanceExecution{Included: included, RecordFound: false, StateHolds: false}, errEffectMissing, "",
		},
	}
	for name, tc := range cases {
		err := judgeExecution(tc.execution, "Token.NoFunds", included.Block, 7)
		switch {
		case tc.wantErr == nil && err != nil:
			t.Errorf("%s: unexpected error %v", name, err)
		case tc.wantErr != nil && !errors.Is(err, tc.wantErr):
			t.Errorf("%s: got %v, want %v", name, err, tc.wantErr)
		case tc.wantText != "" && (err == nil || !strings.Contains(err.Error(), tc.wantText)):
			t.Errorf("%s: %v does not say %q", name, err, tc.wantText)
		}
	}
}

// A failure names the failure in its error, so the message does not hide what the call returned.
func TestAFailedCallNamesItsErrorAndTheState(t *testing.T) {
	err := judgeExecution(GovernanceExecution{Included: Included{Block: 9}, RecordFound: true, Outcome: GovernanceFailed, StateHolds: true}, "Token.NoFunds", 9, 3)
	if err == nil || !strings.Contains(err.Error(), "Token.NoFunds") || !strings.Contains(err.Error(), "already holds") {
		t.Fatalf("the failure must name its error and the state: %v", err)
	}
}
