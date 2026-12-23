package tenantcall

import (
	"encoding/hex"
	"encoding/json"
	"os"
	"strings"
	"testing"
)

// The second K9 fixture: captured from a running node by the E2E probe run
// 51261988692 (suite 70, then the capture in the same job). The lease is one
// that the consumer stopped with request_completion; the completion and the
// schedule are in the blocks below. Rules are the same ones the Rust twin uses.
const (
	capturedLease     = uint64(4294967296)
	capturedCompleted = uint64(301)
	capturedSchedule  = uint64(284)
)

type capturedBlock struct {
	Header struct {
		Number string `json:"number"`
	} `json:"header"`
	Extrinsics []string `json:"extrinsics"`
}

func readCaptured(t *testing.T, name string, v any) {
	t.Helper()
	b, err := os.ReadFile("testdata/k9/" + name)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(b, v); err != nil {
		t.Fatal(err)
	}
}

func capturedExtrinsics(t *testing.T, raw []string) (exts []Extrinsic, schedules []ScheduleCall) {
	t.Helper()
	for _, h := range raw {
		b, err := hex.DecodeString(strings.TrimPrefix(h, "0x"))
		if err != nil {
			t.Fatal(err)
		}
		d, err := DecodeSignedExtrinsic(b)
		if err != nil {
			continue // unsigned inherents
		}
		if lease, ok, err := LeaseCompletion(d.Call); err != nil {
			t.Fatal(err)
		} else if ok {
			exts = append(exts, Extrinsic{Signer: d.Signer, Wrapper: WrapperNone, Outer: &Call{Name: CompletionCall, Lease: lease}})
		}
		if hash, ok, err := ScheduledResourceHash(d.Call); err != nil {
			t.Fatal(err)
		} else if ok {
			v, err := ScheduleVersion(d.Call)
			if err != nil {
				t.Fatal(err)
			}
			schedules = append(schedules, ScheduleCall{Signer: d.Signer, Hash: hash, Version: v})
		}
	}
	return exts, schedules
}

func TestTheCapturedBlocksGiveTheTenantCompletionAndScope(t *testing.T) {
	var value struct {
		Consumer string `json:"consumer"`
		Provider string `json:"provider"`
		Value    string `json:"value"`
		State    uint8  `json:"state"`
	}
	readCaptured(t, "leases-value.json", &value)
	raw, err := hex.DecodeString(strings.TrimPrefix(value.Value, "0x"))
	if err != nil {
		t.Fatal(err)
	}
	lease, err := DecodeLease(raw)
	if err != nil {
		t.Fatal(err)
	}
	var consumer Account
	c, _ := hex.DecodeString(value.Consumer)
	copy(consumer[:], c)
	if lease.Consumer != consumer || lease.State != LeaseCompleted || lease.Start != 284 || lease.End != 20284 {
		t.Fatalf("captured lease record does not match the capture: %+v", lease)
	}

	var completion capturedBlock
	readCaptured(t, "completion-block.json", &completion)
	cExts, _ := capturedExtrinsics(t, completion.Extrinsics)
	if got := FindCompletion(cExts, consumer, capturedLease); got != Found {
		t.Fatalf("the completion block must give Found for the consumer, got %v", got)
	}
	if !TenantRequestedHolds(lease, uint32(capturedCompleted), uint32(capturedCompleted), Found) {
		t.Fatal("the captured lease must give TENANT_REQUESTED at its terminal block")
	}

	var scheduled capturedBlock
	readCaptured(t, "schedule-block.json", &scheduled)
	_, sched := capturedExtrinsics(t, scheduled.Extrinsics)
	if got := ScheduleScope(sched, lease.ResourceHash, consumer, Account{}); got != ScopeTenantSigned {
		t.Fatalf("the captured schedule (version 2, signed by the consumer) must give tenant-signed, got %v", got)
	}
}
