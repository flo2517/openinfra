package tenantclient

import (
	"bytes"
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
