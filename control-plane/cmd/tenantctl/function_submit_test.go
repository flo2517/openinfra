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

// A function is pinned by its own flag: a valid digest must pass the image check without --image,
// and fail later, at the wallet read (the wallet here does not exist).
func TestSubmitAcceptsAPinnedFunctionWithoutImage(t *testing.T) {
	digest := "busybox@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	err := run(functionSubmitArgs("--function-image", digest, "--function-memory-mb", "128"))
	if err != nil && strings.Contains(err.Error(), "must be pinned") {
		t.Fatalf("a pinned function image must not be refused as a tag without --image: %v", err)
	}
	if err == nil || !strings.Contains(err.Error(), "wallet") {
		t.Fatalf("a valid function submit must reach the wallet read, got: %v", err)
	}
}
