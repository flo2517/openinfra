package tenantclient

import (
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"testing"

	"github.com/openinfra/network/internal/blockchainbridge"
)

func TestDecodeRoundTripsTheRealEncoders(t *testing.T) {
	var hash [32]byte
	for i := range hash {
		hash[i] = byte(i)
	}
	raw, err := EncodeScheduleWorkloadCall(ScheduleParams{
		SpecHash: hash, Profile: 1, CPUMillicores: 500, RAMMB: 512, StorageGB: 2,
		Zone: "eu-west", MinReputationBps: 7000, RequiresVM: true, DurationBlocks: 900,
		DeliveryLocators: []string{"https://mailbox.example/a", "https://mailbox.example/b"},
	})
	if err != nil {
		t.Fatal(err)
	}
	got, err := DecodeCall(raw)
	if err != nil {
		t.Fatalf("decode schedule_workload: %v", err)
	}
	if got.Name != "schedule_workload" {
		t.Fatalf("name = %s", got.Name)
	}
	want := map[string]string{
		"profile":      "1",
		"requirements": "{cpu_millicores=500, ram_mb=512, storage_gb=2, gpu_count=0}",
		"constraints":  `{required_zone="eu-west", min_reputation_bps=7000, requires_vm=true}`,
		"duration":     "900",
		"spec_version": "2",
		"delivery":     `["https://mailbox.example/a", "https://mailbox.example/b"]`,
	}
	for _, a := range got.Args {
		if w, ok := want[a.Name]; ok && a.Value != w {
			t.Errorf("%s = %q, want %q", a.Name, a.Value, w)
		}
	}
	if got.Args[0].Name != "workload_id_hash" || got.Args[0].Value != "0x"+hex.EncodeToString(hash[:]) {
		t.Errorf("workload_id_hash = %q", got.Args[0].Value)
	}

	rc, err := DecodeCall(EncodeRequestCompletionCall(42))
	if err != nil {
		t.Fatalf("decode request_completion: %v", err)
	}
	if rc.Name != "request_completion" || len(rc.Args) != 1 || rc.Args[0].Value != "42" {
		t.Fatalf("request_completion decoded as %+v", rc)
	}
}

func TestDecodeReadsAReplicaGroup(t *testing.T) {
	locator := make([]byte, LocatorLen)
	copy(locator, "https://mailbox.example/a")
	other := make([]byte, LocatorLen)
	copy(other, "https://mailbox.example/b")
	raw, err := blockchainbridge.EncodeScheduleReplicaGroupCall(blockchainbridge.ReplicaGroupRequest{
		GroupCommitment:  [32]byte{0xc0},
		WorkloadIDHashes: [][32]byte{{0x01}, {0x02}},
		Deliveries:       [][][]byte{{locator}, {other}},
		Shared: blockchainbridge.ScheduleRequest{
			Profile: 1, CPUMillicores: 1000, RAMMB: 100, StorageGB: 10, GPUCount: 2, DurationBlocks: 100,
		},
	}, blockchainbridge.SpecVersionTenantV2)
	if err != nil {
		t.Fatal(err)
	}
	got, err := DecodeCall(raw)
	if err != nil {
		t.Fatalf("decode schedule_replica_group: %v", err)
	}
	if got.Name != "schedule_replica_group" {
		t.Fatalf("name = %s", got.Name)
	}
	want := map[string]string{
		"deliveries":   `[["https://mailbox.example/a"], ["https://mailbox.example/b"]]`,
		"requirements": "{cpu_millicores=1000, ram_mb=100, storage_gb=10, gpu_count=2}",
		"duration":     "100",
	}
	for _, a := range got.Args {
		if w, ok := want[a.Name]; ok && a.Value != w {
			t.Errorf("%s = %q, want %q", a.Name, a.Value, w)
		}
	}
}

func TestDecodeRefusesWhatItCannotShowPlainly(t *testing.T) {
	ok := EncodeRequestCompletionCall(7)
	setLeaseState := func(v byte) []byte {
		return append([]byte{LeasePalletIndex, 1}, append(binary.LittleEndian.AppendUint64(nil, 7), v)...)
	}
	cases := map[string][]byte{
		"unknown pallet (System remark, 0/0)": {0, 0, 1, 2, 3},
		"unknown call on a known pallet":      {LeasePalletIndex, 9, 0, 0, 0, 0, 0, 0, 0, 0},
		"too short for an index":              {LeasePalletIndex},
		"truncated lease id":                  ok[:len(ok)-1],
		"leftover bytes after the lease id":   append(append([]byte{}, ok...), 0xff),
		"lease state that does not exist":     setLeaseState(9),
		"bool that is not 0 or 1":             {SchedulingPalletIndex, 3, 2},
		"empty input":                         {},
	}
	for name, raw := range cases {
		if _, err := DecodeCall(raw); !errors.Is(err, ErrCallRefused) {
			t.Errorf("%s: err = %v, want a refusal", name, err)
		}
	}
}

func TestDecodeRefusesBadLocatorsAndBigCompact(t *testing.T) {
	// Three locators: over the ADR-045 bound of two.
	raw, err := EncodeScheduleWorkloadCall(ScheduleParams{DeliveryLocators: []string{"a", "b"}})
	if err != nil {
		t.Fatal(err)
	}
	// Patch the locator count (the byte before the first locator) to 3.
	countAt := len(raw) - 2*LocatorLen - 1
	bad := append([]byte{}, raw...)
	bad[countAt] = 3 << 2
	if _, err := DecodeCall(bad); !errors.Is(err, ErrCallRefused) {
		t.Errorf("3 locators: err = %v, want a refusal", err)
	}
	// A locator with a control byte in it is not plain text.
	ctl := append([]byte{}, raw...)
	ctl[len(ctl)-LocatorLen] = 0x07
	if _, err := DecodeCall(ctl); !errors.Is(err, ErrCallRefused) {
		t.Errorf("control byte in a locator: err = %v, want a refusal", err)
	}
	// Big-integer compact mode (low bits 0b11) is not used by this vocabulary.
	bigCompact := []byte{SchedulingPalletIndex, 0}
	bigCompact = append(bigCompact, make([]byte, 32+1+12+4)...)
	bigCompact = append(bigCompact, 0x03)
	if _, err := DecodeCall(bigCompact); !errors.Is(err, ErrCallRefused) {
		t.Errorf("big compact: err = %v, want a refusal", err)
	}
}

// The table must agree with the committed manifest and its type graph, so the
// decoder cannot accept a call the runtime metadata does not define.
func TestDecoderTableMatchesTheManifest(t *testing.T) {
	root := filepath.Join("..", "..", "..", "sdk", "metadata")
	var calls struct {
		Pallets []struct {
			Name  string `json:"name"`
			Index byte   `json:"index"`
			Calls []struct {
				Name  string `json:"name"`
				Index byte   `json:"index"`
				Args  []struct {
					Name string `json:"name"`
				} `json:"args"`
			} `json:"calls"`
		} `json:"pallets"`
	}
	readJSON(t, filepath.Join(root, "tenant-calls.json"), &calls)
	var types struct {
		Calls []struct {
			Pallet      string `json:"pallet"`
			PalletIndex byte   `json:"pallet_index"`
			Name        string `json:"name"`
			Index       byte   `json:"index"`
			Args        []struct {
				Name string `json:"name"`
				Type int    `json:"type"`
			} `json:"args"`
		} `json:"calls"`
		Types map[string]struct {
			Kind   string `json:"kind"`
			Fields []struct {
				Name string `json:"name"`
				Type int    `json:"type"`
			} `json:"fields"`
		} `json:"types"`
	}
	readJSON(t, filepath.Join(root, "tenant-call-types.json"), &types)

	manifestCount := 0
	for _, p := range calls.Pallets {
		manifestCount += len(p.Calls)
	}
	if manifestCount != len(manifestCalls) {
		t.Fatalf("manifest has %d calls, the decoder table has %d", manifestCount, len(manifestCalls))
	}
	for _, mc := range types.Calls {
		spec, ok := lookupCall(mc.PalletIndex, mc.Index)
		if !ok || spec.Name != mc.Name {
			t.Errorf("%s (pallet %d, call %d) is in the manifest but not in the decoder table", mc.Name, mc.PalletIndex, mc.Index)
			continue
		}
		if len(spec.Args) != len(mc.Args) {
			t.Errorf("%s: %d args in the table, %d in the manifest", mc.Name, len(spec.Args), len(mc.Args))
			continue
		}
		for i, arg := range mc.Args {
			if spec.Args[i].Name != arg.Name {
				t.Errorf("%s arg %d: %q in the table, %q in the manifest", mc.Name, i, spec.Args[i].Name, arg.Name)
			}
			if want, ok := kindTypeID[spec.Args[i].Kind]; !ok || want != arg.Type {
				t.Errorf("%s.%s: the table's type does not match manifest type %d", mc.Name, arg.Name, arg.Type)
			}
		}
		// Composite arguments: the decoder's field order must be the manifest's.
		for i, arg := range spec.Args {
			if arg.Kind != kindRequirements && arg.Kind != kindConstraints {
				continue
			}
			typeID := mc.Args[i].Type
			fields := types.Types[strconv.Itoa(typeID)].Fields
			wantFields := compositeFields[arg.Kind]
			if len(fields) != len(wantFields) {
				t.Errorf("%s.%s: %d fields in the manifest, %d in the decoder", mc.Name, arg.Name, len(fields), len(wantFields))
				continue
			}
			for j, f := range fields {
				if f.Name != wantFields[j].Name || kindTypeID[wantFields[j].Kind] != f.Type {
					t.Errorf("%s.%s field %d does not match the manifest", mc.Name, arg.Name, j)
				}
			}
		}
	}
}

// kindTypeID maps each decoder kind to the manifest type id it reads.
var kindTypeID = map[argKind]int{
	kindBytes32: 1, kindU8: 2, kindU16: 62, kindU32: 4, kindU64: 6, kindBool: 9,
	kindAccount: 0, kindLeaseState: 50, kindZoneBytes: 133, kindLocators: 68,
	kindRequirements: 147, kindConstraints: 148,
	kindHashes: 149, kindDeliveries: 151,
}

var compositeFields = map[argKind][]argSpec{
	kindRequirements: {{"cpu_millicores", kindU32}, {"ram_mb", kindU64}, {"storage_gb", kindU64}, {"gpu_count", kindU8}},
	kindConstraints:  {{"required_zone", kindZoneBytes}, {"min_reputation_bps", kindU16}, {"requires_vm", kindBool}},
}

func readJSON(t *testing.T, path string, into any) {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	if err := json.Unmarshal(raw, into); err != nil {
		t.Fatalf("parse %s: %v", path, err)
	}
}
