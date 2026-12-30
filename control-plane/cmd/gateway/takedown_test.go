package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// A gateway that cannot read its take-down list does not start, and it says so before it opens
// anything: starting with an empty list would serve again what was taken down.
func TestAGatewayWithoutItsTakeDownListDoesNotStart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "takedown.txt")
	start := func(sni string) error {
		_, err := wire(settings{intakeAddr: "127.0.0.1:0", routeAddr: "127.0.0.1:0", sniAddr: sni, takeDownFile: path}, nil, nil, time.Now)
		return err
	}
	if err := start("127.0.0.1:0"); err == nil || !strings.Contains(err.Error(), "--take-down-file") {
		t.Fatalf("a missing list: %v", err)
	}
	if err := os.WriteFile(path, []byte("Not A Name\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := start("127.0.0.1:0"); err == nil || !strings.Contains(err.Error(), "line 1") {
		t.Fatalf("a wrong list: %v", err)
	}
	if err := start(""); err == nil || !strings.Contains(err.Error(), "needs --sni-listen") {
		t.Fatalf("a list with no listener by name: %v", err)
	}
}
