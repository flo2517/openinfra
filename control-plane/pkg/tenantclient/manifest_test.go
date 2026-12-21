package tenantclient

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

// The Go encoders are hand-written. This test ties them to the runtime
// manifest, sdk/metadata/tenant-calls.json (generated from the committed
// runtime metadata by blockchain/tools/tenant-codegen, and checked in CI), so
// a runtime change that renumbers or reshapes these calls fails here.
type manifestFile struct {
	Pallets []struct {
		Name  string `json:"name"`
		Index uint8  `json:"index"`
		Calls []struct {
			Name  string `json:"name"`
			Index uint8  `json:"index"`
			Args  []struct {
				Name string `json:"name"`
			} `json:"args"`
		} `json:"calls"`
	} `json:"pallets"`
}

func loadManifest(t *testing.T) manifestFile {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "..", "sdk", "metadata", "tenant-calls.json"))
	if err != nil {
		t.Fatal(err)
	}
	var m manifestFile
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	return m
}

func manifestCall(t *testing.T, m manifestFile, pallet, call string) (palletIndex, callIndex uint8, args []string) {
	t.Helper()
	for _, p := range m.Pallets {
		if p.Name != pallet {
			continue
		}
		for _, c := range p.Calls {
			if c.Name != call {
				continue
			}
			for _, a := range c.Args {
				args = append(args, a.Name)
			}
			return p.Index, c.Index, args
		}
	}
	t.Fatalf("%s::%s is missing from the manifest", pallet, call)
	return 0, 0, nil
}

func TestEncodersMatchRuntimeManifest(t *testing.T) {
	m := loadManifest(t)

	pallet, call, args := manifestCall(t, m, "Scheduling", "schedule_workload")
	if pallet != 19 || call != 0 {
		t.Fatalf("schedule_workload index = %d/%d, want 19/0", pallet, call)
	}
	wantArgs := []string{"workload_id_hash", "profile", "requirements", "constraints", "duration", "spec_version", "delivery"}
	if !reflect.DeepEqual(args, wantArgs) {
		t.Fatalf("schedule_workload args = %v, want %v", args, wantArgs)
	}
	encoded, err := EncodeScheduleWorkloadCall(ScheduleParams{Profile: 1, DeliveryLocators: []string{"probe"}})
	if err != nil {
		t.Fatalf("encode schedule_workload: %v", err)
	}
	if encoded[0] != pallet || encoded[1] != call {
		t.Fatalf("encoded schedule_workload starts %x, want %x%x", encoded[:2], pallet, call)
	}

	pallet, call, args = manifestCall(t, m, "Lease", "request_completion")
	if pallet != 12 || call != 2 {
		t.Fatalf("request_completion index = %d/%d, want 12/2", pallet, call)
	}
	if !reflect.DeepEqual(args, []string{"lease_id"}) {
		t.Fatalf("request_completion args = %v, want [lease_id]", args)
	}
	if got := EncodeRequestCompletionCall(1); got[0] != pallet || got[1] != call {
		t.Fatalf("encoded request_completion starts %x, want %x%x", got[:2], pallet, call)
	}
}
