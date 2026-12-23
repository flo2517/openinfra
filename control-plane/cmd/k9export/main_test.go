package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestK9ExportRefusesToRunWithoutANode(t *testing.T) {
	err := run([]string{"-lease", "1"}, &bytes.Buffer{})
	if err == nil || !strings.Contains(err.Error(), "-rpc is required") {
		t.Fatalf("want a refusal naming -rpc, got %v", err)
	}
}

func TestK9ExportRefusesABadBridgeAccount(t *testing.T) {
	err := run([]string{"-rpc", "http://127.0.0.1:1", "-lease", "1", "-bridge", "abcd"}, &bytes.Buffer{})
	if err == nil || !strings.Contains(err.Error(), "-bridge") {
		t.Fatalf("want a refusal naming -bridge, got %v", err)
	}
}
