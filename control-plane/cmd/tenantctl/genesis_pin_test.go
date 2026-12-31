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
			ID     json.RawMessage `json:"id"`
			Method string          `json:"method"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		w.Header().Set("Content-Type", "application/json")
		if req.Method == "state_getStorage" { // nothing stored: no account changed its key on this chain
			fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%s,"result":null}`, req.ID)
			return
		}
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
	if err := checkStoredGenesis(wallet, genesisB, false); err != nil {
		t.Fatalf("a wallet with no pin has nothing to check: %v", err)
	}
	if err := writeGenesisPin(wallet, genesisA); err != nil {
		t.Fatal(err)
	}
	if err := checkStoredGenesis(wallet, genesisA, false); err != nil {
		t.Fatalf("the pinned genesis must pass: %v", err)
	}
	if err := checkStoredGenesis(wallet, genesisB, false); err == nil {
		t.Fatal("another genesis must be refused against the pin")
	}
}

// keyUses are the calls that read a wallet's key material. Every function that
// reads the key must pin the genesis (EF4), or appear in nonChainKeyUses with the
// reason it binds no chain genesis.
var keyUses = map[string]bool{
	"loadWalletSeed":        true,
	"loadWalletComposite":   true,
	"loadOrCreateMLDSASeed": true,
	"LoadSeed":              true, // tenantwallet.LoadSeed
	"AccountFromSeed":       true, // tenantclient.AccountFromSeed
	"NewPrivateKey":         true, // compositesig.NewPrivateKey
	"NewKeyFromSeed":        true, // ed25519.NewKeyFromSeed
}

// keyPrimitives read the key for their callers. Their callers are checked instead.
var keyPrimitives = map[string]bool{
	"loadWalletSeed":        true,
	"loadWalletComposite":   true,
	"loadOrCreateMLDSASeed": true,
}

// nonChainKeyUses lists the functions that read the wallet key and do not bind a
// chain genesis, with the reason. A listed function must not sign for the chain.
var nonChainKeyUses = map[string]string{
	"openLeaseStore":          "opens the storage client for the lease listing (logs --lease); the key authenticates to storage nodes only, signs no chain extrinsic",
	"runAccount":              "prints the account derived from the wallet; signs nothing",
	"logsGrantPreflight":      "reads the storage client key and its grant key to check them before paying; signs no chain extrinsic",
	"runAccountPublicKey":     "prints the public keys of the wallet; signs nothing",
	"runAccountBalance":       "reads the account's balance from the chain; signs nothing",
	"printAccountNotice":      "prints the account of a keystore it migrates; signs nothing",
	"runLoginSign":            "signs a dashboard login challenge (ADR-014), not a chain message",
	"runIngressDeclare":       "signs an ingress declaration for one gateway (ADR-069 Amendment 2), not a chain message; the genesis is a signed field the gateway checks",
	"runObject":               "signs object-storage requests with the wallet key, not chain messages",
	"runImages":               "signs object-storage requests with the wallet key (push-layers), not chain messages",
	"runS3Serve":              "signs S3 requests with the wallet key, not chain messages",
	"loadCompositeKey":        "loads the snapshot's own composite key file (--snapshot-key), not the wallet",
	"fetchObservationObjects": "fetches sealed observation objects from storage; signs nothing, and the reader checks each batch with the pinned provider key",
	"writeStorageKey":         "derives the storage client key from the secrets root; reads no wallet",
}

func callName(call *ast.CallExpr) (pkg, name string) {
	switch f := call.Fun.(type) {
	case *ast.SelectorExpr:
		if x, ok := f.X.(*ast.Ident); ok {
			pkg = x.Name
		}
		return pkg, f.Sel.Name
	case *ast.Ident:
		return "", f.Name
	}
	return "", ""
}

type keyUser struct {
	pos   string
	reads bool
	signs bool
	pins  bool
}

// keyUsers maps each function that reads the wallet key to what it does.
func keyUsers(fset *token.FileSet, files []*ast.File) map[string]keyUser {
	out := map[string]keyUser{}
	for _, file := range files {
		for _, decl := range file.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Body == nil || keyPrimitives[fn.Name.Name] {
				continue
			}
			var u keyUser
			u.pos = fset.Position(fn.Pos()).String()
			ast.Inspect(fn.Body, func(n ast.Node) bool {
				call, ok := n.(*ast.CallExpr)
				if !ok {
					return true
				}
				pkg, name := callName(call)
				// hybridkem.NewPrivateKey reads a consumer's key, not the wallet's.
				wallet := keyUses[name] && !(name == "NewPrivateKey" && pkg != "compositesig")
				u.reads = u.reads || wallet
				u.signs = u.signs || signingCalls[name] || (pkg == "queuequery" && name == "Core")
				u.pins = u.pins || pinGuards[name]
				return true
			})
			if u.reads {
				out[fn.Name.Name] = u
			}
		}
	}
	return out
}

func packageFiles(t *testing.T) (*token.FileSet, []*ast.File) {
	t.Helper()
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
	return fset, files
}

// TestEveryUseOfTheWalletKeyPinsOrIsListed fails when a function reads the
// wallet's key (seed, composite, or account) without pinning the genesis and
// without a reviewed entry in nonChainKeyUses.
func TestEveryUseOfTheWalletKeyPinsOrIsListed(t *testing.T) {
	fset, files := packageFiles(t)
	var bad []string
	for name, u := range keyUsers(fset, files) {
		if u.pins {
			continue
		}
		if _, listed := nonChainKeyUses[name]; listed {
			continue
		}
		bad = append(bad, u.pos+" "+name)
	}
	sort.Strings(bad)
	if len(bad) > 0 {
		t.Fatalf("these functions read the wallet key without the genesis pin (call resolveSigningGenesis or checkStoredGenesis, or list them in nonChainKeyUses with a reason):\n%s", strings.Join(bad, "\n"))
	}
}

// TestListedKeyUsesDoNotSignForTheChain keeps the list honest: each entry still
// reads the key, gives a reason, and does not sign for the chain.
func TestListedKeyUsesDoNotSignForTheChain(t *testing.T) {
	fset, files := packageFiles(t)
	users := keyUsers(fset, files)
	for name, reason := range nonChainKeyUses {
		if strings.TrimSpace(reason) == "" {
			t.Errorf("%s: nonChainKeyUses needs a reason", name)
		}
		u, ok := users[name]
		if !ok {
			t.Errorf("%s is listed in nonChainKeyUses but no longer reads the wallet key: remove it", name)
			continue
		}
		if u.signs || u.pins {
			t.Errorf("%s is listed in nonChainKeyUses but signs for the chain or pins: remove it from the list", name)
		}
	}
}

// TestTheKeyGuardCatchesAKeyUseThatSkipsThePin checks the key check itself.
func TestTheKeyGuardCatchesAKeyUseThatSkipsThePin(t *testing.T) {
	src := `package main
func leaks(w string) { loadWalletComposite(w) }
func pinned(w string) { loadWalletSeed(w); resolveSigningGenesis(ctx, c, w, o, e) }
func loadWalletSeed(p string) ([]byte, error) { return tenantwallet.LoadSeed(p, nil, nil) }
`
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, "sample.go", src, 0)
	if err != nil {
		t.Fatal(err)
	}
	users := keyUsers(fset, []*ast.File{file})
	if len(users) != 2 || users["leaks"].pins || !users["pinned"].pins {
		t.Fatalf("the key guard should read leaks (unpinned) and pinned (pinned) only, got %v", users)
	}
	if _, ok := users["loadWalletSeed"]; ok {
		t.Fatal("primitives are checked through their callers, not themselves")
	}
}

// TestCheckStoredGenesisPinsTheFirstUse covers queue send, ack, receive and
// recover: a wallet with no pin records the genesis named on first use, and a
// different one is refused afterwards.
func TestCheckStoredGenesisPinsTheFirstUse(t *testing.T) {
	wallet := pinTestWallet(t)
	if err := checkStoredGenesis(wallet, genesisA, false); err != nil {
		t.Fatal(err)
	}
	stored, err := readGenesisPin(wallet)
	if err != nil || stored == nil || *stored != genesisA {
		t.Fatalf("the first use must pin the wallet, got %v %v", stored, err)
	}
	err = checkStoredGenesis(wallet, genesisB, false)
	if err == nil || !strings.Contains(err.Error(), "--accept-genesis") {
		t.Fatalf("a later use with another genesis must be refused and say how to accept it, got %v", err)
	}
	if err := checkStoredGenesis(wallet, genesisB, true); err != nil {
		t.Fatalf("--accept-genesis must re-pin, got %v", err)
	}
	if stored, _ := readGenesisPin(wallet); stored == nil || *stored != genesisB {
		t.Fatal("the re-pin must hold the accepted genesis")
	}
}

// TestPinWriteIsAtomicAndPrivate checks that the pin is written through a
// temporary file that is renamed into place, with mode 0600, and no temporary
// file is left behind.
func TestPinWriteIsAtomicAndPrivate(t *testing.T) {
	wallet := pinTestWallet(t)
	if err := writeGenesisPin(wallet, genesisA); err != nil {
		t.Fatal(err)
	}
	if err := writeGenesisPin(wallet, genesisB); err != nil {
		t.Fatal(err)
	}
	entries, err := os.ReadDir(filepath.Dir(wallet))
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if strings.Contains(e.Name(), ".tmp-") {
			t.Fatalf("a temporary file was left behind: %s", e.Name())
		}
	}
	info, err := os.Stat(genesisPinPath(wallet))
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("the pin must be mode 0600, got %v", info.Mode().Perm())
	}
	stored, err := readGenesisPin(wallet)
	if err != nil || stored == nil || *stored != genesisB {
		t.Fatalf("the pin must hold the last write, got %v %v", stored, err)
	}
}
