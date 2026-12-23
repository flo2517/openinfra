package tenantcall

import "testing"

func TestTheThreeAnswersForTenantRequested(t *testing.T) {
	done := Lease{State: LeaseCompleted}
	cases := []struct {
		name  string
		l     Lease
		term  uint32
		at    uint32
		found Result
		want  Answer
	}{
		{"holds", done, 100, 100, Found, AnswerHolds},
		{"failed_someone_else_completed", done, 100, 100, NotFound, AnswerFailed},
		{"unknown_wrapper_is_not_verified", done, 100, 100, NotVerified, AnswerNotVerified},
		{"terminal_after_anchor_is_not_verified", done, 101, 100, Found, AnswerNotVerified},
		{"lease_still_active_is_not_verified", Lease{State: LeaseActive}, 100, 100, NotFound, AnswerNotVerified},
	}
	for _, c := range cases {
		if got := TenantRequestedAnswer(c.l, c.term, c.at, c.found); got != c.want {
			t.Errorf("%s: got %v, want %v", c.name, got, c.want)
		}
	}
}
