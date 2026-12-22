package tenantclient

import (
	"bytes"
	"strings"
	"testing"
)

// request_completion(7) = pallet 12, call 2, lease id 7 as LE u64.
func TestEncodeRequestCompletionCallGoldenBytes(t *testing.T) {
	got := EncodeRequestCompletionCall(7)
	want := []byte{12, 2, 7, 0, 0, 0, 0, 0, 0, 0}
	if !bytes.Equal(got, want) {
		t.Fatalf("EncodeRequestCompletionCall(7) = %x, want %x", got, want)
	}
}

// The refusal names the state, the timeout and the way forward, so a destroy can be retried.
func TestNotStartedErrorSaysWhenTheLeaseCanBeAbandoned(t *testing.T) {
	err := notStartedError(9)
	for _, want := range []string{"has not started yet", "still Created", "4096 blocks", "destroy again"} {
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("error %q does not mention %q", err, want)
		}
	}
}
