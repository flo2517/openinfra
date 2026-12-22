package main

import (
	"context"
	"encoding/json"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/openinfra/network/pkg/tenantclient"
)

// signingCalls are the calls that sign with the tenant's key or bind a signature
// to a chain genesis. A function that makes one must also resolve the genesis
// through the pin (EF4).
var signingCalls = map[string]bool{
	"Submit":            true, // tenantclient.Submit
	"SignEnvelope":      true,
	"RequestCompletion": true,
	"RegisterQueue":     true,
	"SignedHeaders":     true, // callerauth.SignedHeaders
}

// pinGuards are the only ways a signing function may obtain its genesis.
var pinGuards = map[string]bool{
	"resolveSigningGenesis": true,
	"checkStoredGenesis":    true,
}

// unpinnedSigners lists the functions that sign and do not go through the pin.
func unpinnedSigners(fset *token.FileSet, files []*ast.File) []string {
	var out []string
	for _, file := range files {
		for _, decl := range file.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Body == nil {
				continue
			}
			signs, guarded := false, false
			ast.Inspect(fn.Body, func(n ast.Node) bool {
				call, ok := n.(*ast.CallExpr)
				if !ok {
					return true
				}
				name := ""
				switch f := call.Fun.(type) {
				case *ast.SelectorExpr:
					name = f.Sel.Name
					// queuequery.Core is the query a recover signs: it binds the genesis.
					if x, ok := f.X.(*ast.Ident); ok && x.Name == "queuequery" && name == "Core" {
						signs = true
					}
				case *ast.Ident:
					name = f.Name
				}
				signs = signs || signingCalls[name]
				guarded = guarded || pinGuards[name]
				return true
			})
			if signs && !guarded {
				out = append(out, fset.Position(fn.Pos()).String()+" "+fn.Name.Name)
			}
		}
	}
	sort.Strings(out)
	return out
}

// TestEverySigningCommandPinsTheGenesis fails when a tenantctl function signs
// without resolving the genesis through the wallet's pin.
func TestEverySigningCommandPinsTheGenesis(t *testing.T) {
	fset := token.NewFileSet()
	matches, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	var files []*ast.File
	for _, name := range matches {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		file, err := parser.ParseFile(fset, name, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		files = append(files, file)
	}
	if bad := unpinnedSigners(fset, files); len(bad) > 0 {
		t.Fatalf("these functions sign without the wallet's genesis pin (call resolveSigningGenesis or checkStoredGenesis):\n%s", strings.Join(bad, "\n"))
	}
}

// TestTheGuardCatchesASigningCommandThatSkipsThePin checks the check itself.
func TestTheGuardCatchesASigningCommandThatSkipsThePin(t *testing.T) {
	src := `package main
func skips(c *tenantclient.Client) { c.SignEnvelope(g, 1, b) }
func pins(c *tenantclient.Client) { resolveSigningGenesis(ctx, c, w, o, e); c.SignEnvelope(g, 1, b) }
func reads(c *tenantclient.Client) { c.GenesisHash(ctx) }
`
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, "sample.go", src, 0)
	if err != nil {
		t.Fatal(err)
	}
	bad := unpinnedSigners(fset, []*ast.File{file})
	if len(bad) != 1 || !strings.HasSuffix(bad[0], " skips") {
		t.Fatalf("the guard should flag only skips, got %v", bad)
	}
}

// fakeChain answers the one RPC the genesis read makes, with the given genesis.
func fakeChain(t *testing.T, genesis [32]byte) string {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			ID json.RawMessage `json:"id"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%s,"result":"0x%x"}`, req.ID, genesis)
	}))
	t.Cleanup(srv.Close)
	return srv.URL
}

func pinTestClient(t *testing.T, node [32]byte) *tenantclient.Client {
	t.Helper()
	client, err := tenantclient.NewClient(fakeChain(t, node), make([]byte, 32), http.DefaultClient)
	if err != nil {
		t.Fatal(err)
	}
	return client
}

func pinTestWallet(t *testing.T) string {
	t.Helper()
	return filepath.Join(t.TempDir(), "tenant.wallet")
}

var (
	genesisA = [32]byte{0xaa, 0xaa, 0xaa}
	genesisB = [32]byte{0xbb, 0xbb, 0xbb}
)

func TestFirstUseStoresTheNodesGenesisAndLaterUsesRefuseAnother(t *testing.T) {
	t.Setenv(genesisEnvVar, "")
	wallet := pinTestWallet(t)
	var stderr strings.Builder

	got, err := resolveSigningGenesis(context.Background(), pinTestClient(t, genesisA), wallet, genesisOptions{}, &stderr)
	if err != nil || got != genesisA {
		t.Fatalf("first use: got %x, %v", got, err)
	}
	info, err := os.Stat(genesisPinPath(wallet))
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("the pin must be stored 0600 next to the wallet: %v %v", info, err)
	}
	if !strings.Contains(stderr.String(), "pinned") {
		t.Fatalf("the first use must say it pinned the genesis, got %q", stderr.String())
	}

	if _, err := resolveSigningGenesis(context.Background(), pinTestClient(t, genesisA), wallet, genesisOptions{}, &stderr); err != nil {
		t.Fatalf("the same chain must pass: %v", err)
	}
	if _, err := resolveSigningGenesis(context.Background(), pinTestClient(t, genesisB), wallet, genesisOptions{}, &stderr); err == nil {
		t.Fatal("a node reporting another genesis must be refused")
	}
}

func TestAcceptGenesisRepinsOnPurpose(t *testing.T) {
	t.Setenv(genesisEnvVar, "")
	wallet := pinTestWallet(t)
	var stderr strings.Builder
	if _, err := resolveSigningGenesis(context.Background(), pinTestClient(t, genesisA), wallet, genesisOptions{}, &stderr); err != nil {
		t.Fatal(err)
	}
	got, err := resolveSigningGenesis(context.Background(), pinTestClient(t, genesisB), wallet, genesisOptions{Accept: true}, &stderr)
	if err != nil || got != genesisB {
		t.Fatalf("--accept-genesis must re-pin to the node: got %x, %v", got, err)
	}
	stored, err := readGenesisPin(wallet)
	if err != nil || stored == nil || *stored != genesisB {
		t.Fatalf("the pin must now be the new genesis: %v %v", stored, err)
	}
}

func TestExplicitGenesisMustMatchTheNodeAndThePin(t *testing.T) {
	t.Setenv(genesisEnvVar, "")
	wallet := pinTestWallet(t)
	var stderr strings.Builder
	explicitB := fmt.Sprintf("%x", genesisB)

	if _, err := resolveSigningGenesis(context.Background(), pinTestClient(t, genesisA), wallet, genesisOptions{Explicit: explicitB}, &stderr); err == nil {
		t.Fatal("a named genesis the node does not report must be refused")
	}
	if _, err := resolveSigningGenesis(context.Background(), pinTestClient(t, genesisA), wallet, genesisOptions{Explicit: fmt.Sprintf("0x%x", genesisA)}, &stderr); err != nil {
		t.Fatalf("a named genesis the node reports must pass: %v", err)
	}
	if _, err := resolveSigningGenesis(context.Background(), pinTestClient(t, genesisB), wallet, genesisOptions{Explicit: explicitB}, &stderr); err == nil {
		t.Fatal("a named genesis that differs from the pin must be refused without --accept-genesis")
	}
}

func TestEnvironmentNamesTheGenesisToo(t *testing.T) {
	wallet := pinTestWallet(t)
	var stderr strings.Builder
	t.Setenv(genesisEnvVar, fmt.Sprintf("%x", genesisB))
	if _, err := resolveSigningGenesis(context.Background(), pinTestClient(t, genesisA), wallet, genesisOptions{}, &stderr); err == nil {
		t.Fatal("OPENINFRA_GENESIS must be checked against the node like --genesis")
	}
	t.Setenv(genesisEnvVar, fmt.Sprintf("%x", genesisA))
	if _, err := resolveSigningGenesis(context.Background(), pinTestClient(t, genesisA), wallet, genesisOptions{}, &stderr); err != nil {
		t.Fatalf("a matching OPENINFRA_GENESIS must pass: %v", err)
	}
	t.Setenv(genesisEnvVar, fmt.Sprintf("%x", genesisB))
	if _, err := resolveSigningGenesis(context.Background(), pinTestClient(t, genesisA), wallet, genesisOptions{Explicit: fmt.Sprintf("%x", genesisA)}, &stderr); err == nil {
		t.Fatal("--genesis and OPENINFRA_GENESIS naming different hashes must be refused")
	}
}

func TestCheckStoredGenesisRefusesAGenesisThatDiffersFromThePin(t *testing.T) {
	wallet := pinTestWallet(t)
	if err := checkStoredGenesis(wallet, genesisB); err != nil {
		t.Fatalf("a wallet with no pin has nothing to check: %v", err)
	}
	if err := writeGenesisPin(wallet, genesisA); err != nil {
		t.Fatal(err)
	}
	if err := checkStoredGenesis(wallet, genesisA); err != nil {
		t.Fatalf("the pinned genesis must pass: %v", err)
	}
	if err := checkStoredGenesis(wallet, genesisB); err == nil {
		t.Fatal("another genesis must be refused against the pin")
	}
}
