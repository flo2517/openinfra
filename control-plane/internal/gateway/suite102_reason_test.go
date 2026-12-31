package gateway

import (
	"os"
	"strings"
	"testing"
)

// TestSuite102RefusalReasonIsTheGatewaysOwn: suite 102 counts the gateway's refusal of a declaration by another
// wallet through its text. The text the suite waits for must be the one the gateway writes, or the suite waits for
// a line that never comes.
func TestSuite102RefusalReasonIsTheGatewaysOwn(t *testing.T) {
	const reason = "the key is not the key in force for the lease's consumer"
	caller, err := os.ReadFile("caller.go")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(caller), `refused("`+reason+`"`) {
		t.Fatalf("caller.go no longer refuses with %q", reason)
	}
	suite, err := os.ReadFile("../../../tests/e2e/suites/102-ingress-declaration.sh")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(suite), `consumer_reason="`+reason+`"`) {
		t.Fatalf("suite 102 does not count the gateway's refusal %q", reason)
	}
}
