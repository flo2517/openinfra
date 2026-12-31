package main

import (
	"os"
	"strings"
	"testing"
)

// The lease janitor signs its chain writes from the bridge account. ADR-064 §2
// requires such a loop to run behind the singleton gate, so that two replicas
// do not both sweep. This checks the wiring in main.go; it does not start the
// loop.
func TestLeaseJanitorRunsBehindTheSingletonGate(t *testing.T) {
	src, err := os.ReadFile("main.go")
	if err != nil {
		t.Fatal(err)
	}
	text := string(src)
	if strings.Contains(text, "go orchestrator.NewLeaseJanitor(") {
		t.Fatal("the lease janitor starts without the singleton gate (ADR-064 §2)")
	}
	if !strings.Contains(text, `gate.Run(ctx, "orchestrator.lease-janitor", orchestrator.NewLeaseJanitor(`) {
		t.Fatal("the lease janitor must run as gate.Run(ctx, \"orchestrator.lease-janitor\", ...) (ADR-064 §2)")
	}
}
