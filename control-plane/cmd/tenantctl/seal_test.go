package main

import (
	"bytes"
	"io"
	"strings"
	"testing"

	"github.com/openinfra/network/pkg/tenantobjects"
)

func TestSealIsConfirmedOnlyByYes(t *testing.T) {
	defer func() { sealAnswer = nil }()
	report := tenantobjects.SealReport{
		Objects:   []tenantobjects.Object{{Name: "report", Size: 5, Holders: []string{"holder-1"}, BlobID: []byte{0xab}}},
		Leftovers: []tenantobjects.SealLeftover{{BlobID: []byte{0xcd}, Nodes: []string{"holder-2"}}},
	}
	for answer, want := range map[string]bool{"yes\n": true, "yes": true, "y\n": false, "\n": false, "": false, "no\nyes\n": false} {
		sealAnswer = strings.NewReader(answer)
		var out bytes.Buffer
		if got := confirmSeal(&out)(report); got != want {
			t.Errorf("%q: %v", answer, got)
		}
		for _, shown := range []string{`"report"`, "holder-1", "cd", "holder-2", "Type yes"} {
			if !strings.Contains(out.String(), shown) {
				t.Errorf("%q is not shown: %s", shown, out.String())
			}
		}
	}
}

// Commands that did without --root before say why they ask for it now.
func TestTheNewRootRequirementSaysWhy(t *testing.T) {
	for _, command := range []string{"rm", "prune", "repair"} {
		args := []string{command, "--index", "i", "--key", "k", "--chain", "c"}
		if command != "prune" {
			args = append(args, "--name", "n")
		}
		if command == "repair" {
			args = append(args, "--nodes", "x")
		}
		err := runObject(args, io.Discard, io.Discard)
		if err == nil || !strings.Contains(err.Error(), "--root: `object "+command+"` writes the index") ||
			!strings.Contains(err.Error(), "Upgrading") {
			t.Errorf("%s: %v", command, err)
		}
	}
}
