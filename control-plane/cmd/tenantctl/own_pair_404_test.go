package main

import (
	"net/http"
	"strings"
	"testing"
)

// A pair answered 404 says plainly that the gateway takes no declaration with a mailbox, so the
// customer does not run the same command again in vain.
func TestAPairAnswered404SaysTheGatewayTakesNoMailboxDeclaration(t *testing.T) {
	if err := pairNotServed(http.StatusNotFound); err == nil || !strings.Contains(err.Error(), "does not take a declaration with a mailbox") {
		t.Fatalf("a 404 for a pair must say the gateway takes no mailbox declaration, got %v", err)
	}
	if err := pairNotServed(http.StatusNoContent); err != nil {
		t.Fatalf("a 204 must not be an error: %v", err)
	}
	if err := pairNotServed(http.StatusAccepted); err != nil {
		t.Fatalf("a 202 must not be an error here: %v", err)
	}
}
