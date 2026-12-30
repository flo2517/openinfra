package blockchainbridge

import (
	"os"
	"regexp"
	"strings"
	"testing"
)

// The scheduling error table must match pallet_scheduling::Error in source order.
func TestSchedulingErrorNamesMatchThePalletSource(t *testing.T) {
	source, err := os.ReadFile("../../../blockchain/pallets/scheduling/src/lib.rs")
	if err != nil {
		t.Fatal(err)
	}
	text := string(source)
	start := strings.Index(text, "pub enum Error<T>")
	if start < 0 {
		t.Fatal("pub enum Error<T> not found in the scheduling pallet")
	}
	body := text[start:]
	end := strings.Index(body, "\n    }\n")
	if end < 0 {
		t.Fatal("the Error enum's end was not found")
	}
	variant := regexp.MustCompile(`(?m)^        ([A-Z][A-Za-z]*),\s*$`)
	var names []string
	for _, m := range variant.FindAllStringSubmatch(body[:end], -1) {
		names = append(names, m[1])
	}
	if len(names) != len(schedulingErrorNames) {
		t.Fatalf("the source has %d variants, the table %d", len(names), len(schedulingErrorNames))
	}
	for i := range names {
		if names[i] != schedulingErrorNames[i] {
			t.Fatalf("variant %d: source %s, table %s", i, names[i], schedulingErrorNames[i])
		}
	}
}

func TestAModuleErrorFromSchedulingIsNamed(t *testing.T) {
	if got := moduleErrorName(schedulingPalletIndex, 17); got != "Scheduling.InsufficientDistinctProviders" {
		t.Fatalf("got %q", got)
	}
}
