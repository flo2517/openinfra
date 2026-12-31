package provider

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-go/tftypes"
)

// nodeOf answers as a node of the given network that holds no lease, and
// records the methods it was asked.
func nodeOf(t *testing.T, genesis [32]byte) (string, func() []string) {
	t.Helper()
	var mu sync.Mutex
	var asked []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var call struct {
			ID     json.RawMessage `json:"id"`
			Method string          `json:"method"`
		}
		_ = json.NewDecoder(r.Body).Decode(&call)
		mu.Lock()
		asked = append(asked, call.Method)
		mu.Unlock()
		var result any
		switch call.Method {
		case "chain_getBlockHash", "chain_getFinalizedHead":
			result = "0x" + hex.EncodeToString(genesis[:])
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": call.ID, "result": result})
	}))
	t.Cleanup(server.Close)
	return server.URL, func() []string {
		mu.Lock()
		defer mu.Unlock()
		return append([]string(nil), asked...)
	}
}

func stateOf(t *testing.T, chain, wallet string) tfsdk.State {
	t.Helper()
	ctx := context.Background()
	var described resource.SchemaResponse
	(&WorkloadResource{}).Schema(ctx, resource.SchemaRequest{}, &described)
	state := tfsdk.State{Schema: described.Schema, Raw: tftypes.NewValue(described.Schema.Type().TerraformType(ctx), nil)}
	diags := state.Set(ctx, &workloadModel{
		ID: types.StringValue("w"), WalletPath: types.StringValue(wallet), Chain: types.StringValue(chain),
		Mailboxes: types.ListNull(types.StringType), Image: types.StringValue("i"), LeaseID: types.Int64Value(7),
	})
	if diags.HasError() {
		t.Fatal(diags)
	}
	return state
}

func testWallet(t *testing.T) string {
	t.Helper()
	wallet := filepath.Join(t.TempDir(), "wallet")
	if err := os.WriteFile(wallet, []byte(strings.Repeat("01", 32)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return wallet
}

func TestAnExistingWorkloadIsNotReadOrStoppedOnAnotherNetwork(t *testing.T) {
	t.Setenv(GenesisEnv, "")
	ctx := context.Background()
	wallet := testWallet(t)
	if err := writePin(wallet, nodeA); err != nil {
		t.Fatal(err)
	}
	url, asked := nodeOf(t, nodeB)
	state := stateOf(t, url, wallet)

	read := resource.ReadResponse{State: state}
	(&WorkloadResource{}).Read(ctx, resource.ReadRequest{State: state}, &read)
	if !read.Diagnostics.HasError() {
		t.Fatal("the read on another network passed")
	}
	if read.State.Raw.IsNull() {
		t.Fatal("a workload that still runs left the state")
	}

	stopped := resource.DeleteResponse{State: state}
	(&WorkloadResource{}).Delete(ctx, resource.DeleteRequest{State: state}, &stopped)
	if !stopped.Diagnostics.HasError() {
		t.Fatal("the destroy on another network passed")
	}
	for _, method := range asked() {
		if method != "chain_getBlockHash" {
			t.Fatalf("another network's node was asked %s", method)
		}
	}
	if pin, _, err := readPin(wallet); err != nil || pin != nodeA {
		t.Fatalf("the pin changed: %x, %v", pin, err)
	}
}

func TestAWorkloadGoneOnItsOwnNetworkStillLeavesTheState(t *testing.T) {
	t.Setenv(GenesisEnv, "")
	ctx := context.Background()
	wallet := testWallet(t)
	if err := writePin(wallet, nodeA); err != nil {
		t.Fatal(err)
	}
	url, _ := nodeOf(t, nodeA)
	state := stateOf(t, url, wallet)
	read := resource.ReadResponse{State: state}
	(&WorkloadResource{}).Read(ctx, resource.ReadRequest{State: state}, &read)
	if read.Diagnostics.HasError() || !read.State.Raw.IsNull() {
		t.Fatalf("a lease that is gone must leave the state: %v", read.Diagnostics)
	}
}

func TestTheNetworkOfAnExistingWorkload(t *testing.T) {
	t.Setenv(GenesisEnv, "")
	wallet := filepath.Join(t.TempDir(), "wallet")
	if known, err := checkGenesis(nodeA, wallet, ""); known || err != nil {
		t.Fatalf("nothing names the network: %v, %v", known, err)
	}
	if _, pinned, _ := readPin(wallet); pinned {
		t.Fatal("a check must not pin the wallet")
	}
	if err := writePin(wallet, nodeA); err != nil {
		t.Fatal(err)
	}
	// The named network decides, also when the wallet was pinned again since.
	if known, err := checkGenesis(nodeB, wallet, hex.EncodeToString(nodeB[:])); !known || err != nil {
		t.Fatalf("the named network was refused: %v", err)
	}
	if _, err := checkGenesis(nodeA, wallet, hex.EncodeToString(nodeB[:])); err == nil {
		t.Fatal("a node of another network than the named one passed")
	}
}
