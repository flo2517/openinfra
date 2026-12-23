package provider

import "testing"

func TestBoundedAttrAcceptsTheMaximumAndRefusesOneAbove(t *testing.T) {
	if v, err := boundedAttr("cpu_millicores", 1<<32-1, 1<<32-1); err != nil || v != 1<<32-1 {
		t.Fatalf("maximum refused: %v", err)
	}
	if _, err := boundedAttr("cpu_millicores", 1<<32, 1<<32-1); err == nil {
		t.Fatal("maximum + 1 accepted")
	} else if got := err.Error(); got[:len("cpu_millicores")] != "cpu_millicores" {
		t.Fatalf("error does not name the attribute: %q", got)
	}
	if _, err := boundedAttr("ram_mb", -1, 1<<63-1); err == nil {
		t.Fatal("negative accepted")
	}
}
