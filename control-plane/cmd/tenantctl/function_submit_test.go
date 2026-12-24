package main

import (
	"errors"
	"strings"
	"testing"

	"github.com/openinfra/network/pkg/tenantclient"
)

// functionSubmitArgs is submitArgs with the function flags in place of --image.
func functionSubmitArgs(extra ...string) []string {
	args := []string{
		"submit",
		"--wallet", "/nonexistent/tenant-seed",
		"--chain", "http://127.0.0.1:1",
		"--mailboxes", "http://127.0.0.1:1",
		"--cpu-millicores", "500",
		"--ram-mb", "128",
		"--storage-gb", "1",
		"--duration-blocks", "5000",
	}
	return append(args, extra...)
}

func TestSubmitRefusesAnInvalidFunctionBlockBeforeTheWallet(t *testing.T) {
	err := run(functionSubmitArgs("--function-image", "busybox:1.36", "--function-memory-mb", "128"))
	if !errors.Is(err, tenantclient.ErrInvalidFunction) {
		t.Fatalf("a tag must be refused with ErrInvalidFunction before the wallet read, got: %v", err)
	}
	if strings.Contains(err.Error(), "wallet") {
		t.Fatalf("the refusal must come before the wallet is read: %v", err)
	}
}

func TestSubmitRefusesMemoryAboveTheStage1Limit(t *testing.T) {
	digest := "busybox@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	err := run(functionSubmitArgs("--function-image", digest, "--function-memory-mb", "513"))
	if err == nil || !strings.Contains(err.Error(), "1..=512") {
		t.Fatalf("memory above 512 MiB must be refused before anything is dialled, got: %v", err)
	}
}

func TestSubmitRefusesAFunctionWithAnImage(t *testing.T) {
	digest := "busybox@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	err := run(functionSubmitArgs("--image", "busybox:1.36", "--function-image", digest, "--function-memory-mb", "128"))
	if err == nil || !strings.Contains(err.Error(), "takes --function-image, not --image") {
		t.Fatalf("a function must not be submitted with --image, got: %v", err)
	}
}

func TestSubmitWithoutAFunctionFlagStillNeedsAnImage(t *testing.T) {
	err := run(functionSubmitArgs())
	if err == nil || !strings.Contains(err.Error(), "--image") {
		t.Fatalf("a workload still needs --image, got: %v", err)
	}
}

// The function verbs are the existing commands under one name: a tag is refused by deploy exactly as
// submit refuses it, and the bare group prints its usage.
func TestFunctionDeployRefusesATagLikeSubmit(t *testing.T) {
	err := run([]string{"function", "deploy", "--wallet", "/nonexistent/tenant-seed", "--chain", "http://127.0.0.1:1",
		"--mailboxes", "http://127.0.0.1:1", "--function-image", "busybox:1.36", "--function-memory-mb", "128",
		"--cpu-millicores", "500", "--ram-mb", "512", "--storage-gb", "1", "--duration-blocks", "5000"})
	if !errors.Is(err, tenantclient.ErrInvalidFunction) {
		t.Fatalf("deploy must refuse a tag with ErrInvalidFunction, got: %v", err)
	}
}

func TestFunctionWithoutAVerbPrintsItsUsage(t *testing.T) {
	err := run([]string{"function"})
	if err == nil || !strings.Contains(err.Error(), "usage: tenantctl function") {
		t.Fatalf("the bare group must print its usage, got: %v", err)
	}
}

// FC2: a function commits its memory for every slot, so its RAM must cover four of them.
func TestSubmitRefusesAFunctionWhoseRAMDoesNotCoverItsSlots(t *testing.T) {
	digest := "busybox@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	err := run(functionSubmitArgs("--function-image", digest, "--function-memory-mb", "128", "--ram-mb", "128"))
	if err == nil || !strings.Contains(err.Error(), "must cover the function's 4 slots") {
		t.Fatalf("128 MB of RAM must be refused for a 128 MB function, got: %v", err)
	}
}

func TestSubmitAcceptsAFunctionWhoseRAMCoversItsSlots(t *testing.T) {
	digest := "busybox@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	err := run(functionSubmitArgs("--function-image", digest, "--function-memory-mb", "128", "--ram-mb", "512"))
	if err != nil && strings.Contains(err.Error(), "slots") {
		t.Fatalf("512 MB covers 4 slots of 128 MB, got: %v", err)
	}
	if err == nil || !strings.Contains(err.Error(), "wallet") {
		t.Fatalf("a covered function must reach the wallet read, got: %v", err)

	}
}
