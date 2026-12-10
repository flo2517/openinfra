package main

import (
	"errors"
	"strings"
	"testing"

	"github.com/openinfra/network/internal/tenantclient"
)

// The #319 gate: `submit` refuses a non-UUID --workload-id before the
// wallet is read and anything is dialled. The tests below point --wallet at
// a file that does not exist and --chain at an unroutable endpoint: if the
// UUID gate did not run first (or ran out of order), the failure would be
// the wallet read's or a connection error's -- never the named UUID one.
func submitArgs(workloadID string) []string {
	args := []string{
		"submit",
		"--wallet", "/nonexistent/tenant-seed",
		"--chain", "http://127.0.0.1:1",
		"--mailboxes", "http://127.0.0.1:1",
		"--image", "docker.io/library/busybox:1.36",
		"--cpu-millicores", "500",
		"--ram-mb", "128",
		"--storage-gb", "1",
		"--duration-blocks", "5000",
	}
	if workloadID != "" {
		args = append(args, "--workload-id", workloadID)
	}
	return args
}

func TestRunRefusesANonUUIDWorkloadID(t *testing.T) {
	// #281's fresh-stack id: human-readable, never a UUID.
	err := run(submitArgs("e2e-70-row1"))
	if !errors.Is(err, tenantclient.ErrWorkloadIDNotUUID) {
		t.Fatalf("a non-UUID --workload-id must refuse with ErrWorkloadIDNotUUID before the wallet read and any dial, got: %v", err)
	}
	if !strings.Contains(err.Error(), "e2e-70-row1") {
		t.Fatalf("the refusal must name the value it got: %v", err)
	}
}

func TestRunAcceptsAUUIDWorkloadID(t *testing.T) {
	// The success side of the gate: a UUID --workload-id passes it and the
	// flow proceeds to its next step (here: reading the wallet seed, which
	// the test points at a missing file -- that error proves the gate
	// passed and the order held).
	err := run(submitArgs("67e55044-10b1-426f-9247-bb680e5fe0c8"))
	if errors.Is(err, tenantclient.ErrWorkloadIDNotUUID) {
		t.Fatalf("a valid UUID --workload-id must pass the gate: %v", err)
	}
	if err == nil || !strings.Contains(err.Error(), "read the wallet seed") {
		t.Fatalf("after the gate the flow must proceed to the wallet read, got: %v", err)
	}
}

func TestRunDefaultsAnEmptyWorkloadID(t *testing.T) {
	// An EMPTY --workload-id is not a refusal: it means "generate a random
	// uuid-v4-shaped id" (newWorkloadID satisfies the contract by
	// construction), so the flow proceeds past the gate to the wallet read.
	err := run(submitArgs(""))
	if errors.Is(err, tenantclient.ErrWorkloadIDNotUUID) {
		t.Fatalf("an empty --workload-id must default, not refuse: %v", err)
	}
	if err == nil || !strings.Contains(err.Error(), "read the wallet seed") {
		t.Fatalf("after defaulting the id the flow must proceed to the wallet read, got: %v", err)
	}
}
