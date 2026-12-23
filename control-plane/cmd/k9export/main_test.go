package main

import (
	"bytes"
	"strings"
	"testing"
)

const anyAnchor = "0x1111111111111111111111111111111111111111111111111111111111111111"

func TestK9ExportRefusesToRunWithoutANode(t *testing.T) {
	err := run([]string{"-lease", "1", "-anchor", anyAnchor, "-bridge", "none"}, &bytes.Buffer{})
	if err == nil || !strings.Contains(err.Error(), "-rpc is required") {
		t.Fatalf("want a refusal naming -rpc, got %v", err)
	}
}

func TestK9ExportRequiresTheAnchorAndTheBridgeFlag(t *testing.T) {
	err := run([]string{"-rpc", "http://127.0.0.1:1", "-lease", "1", "-bridge", "none"}, &bytes.Buffer{})
	if err == nil || !strings.Contains(err.Error(), "-anchor is required") {
		t.Fatalf("want a refusal naming -anchor, got %v", err)
	}
	err = run([]string{"-rpc", "http://127.0.0.1:1", "-lease", "1", "-anchor", anyAnchor}, &bytes.Buffer{})
	if err == nil || !strings.Contains(err.Error(), "-bridge is required") {
		t.Fatalf("want a refusal naming -bridge, got %v", err)
	}
}

func TestK9ExportRefusesABadBridgeAccount(t *testing.T) {
	err := run([]string{"-rpc", "http://127.0.0.1:1", "-lease", "1", "-anchor", anyAnchor, "-bridge", "abcd"}, &bytes.Buffer{})
	if err == nil || !strings.Contains(err.Error(), "-bridge must be 32 bytes") {
		t.Fatalf("want a refusal naming the bridge account, got %v", err)
	}
}
