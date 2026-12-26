package tenantclient

import (
	"strings"
	"testing"
)

func TestRefusalMessageSaysWhatTheCustomerCanDo(t *testing.T) {
	msg := RefusalMessage("Scheduling.NoEligibleProvider")
	for _, want := range []string{"no provider matches", "try again later", "Only the transaction fee was charged"} {
		if !strings.Contains(msg, want) {
			t.Errorf("message %q lacks %q", msg, want)
		}
	}
	if strings.Contains(msg, "did not finalize") {
		t.Errorf("a refusal must not read as a timeout: %q", msg)
	}
}

func TestRefusalMessageNamesAnUnknownRefusal(t *testing.T) {
	msg := RefusalMessage("BadOrigin")
	if !strings.Contains(msg, "BadOrigin") || !strings.Contains(msg, "Only the transaction fee was charged") {
		t.Errorf("unknown refusal message %q", msg)
	}
}
