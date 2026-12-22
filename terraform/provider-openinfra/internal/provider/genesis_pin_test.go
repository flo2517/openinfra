package provider

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

// fill is a 32-byte genesis of one repeated byte, so its hex is 64 characters.
func fill(b byte) [32]byte {
	var out [32]byte
	for i := range out {
		out[i] = b
	}
	return out
}

var (
	nodeA = fill(0xaa)
	nodeB = fill(0xbb)
)

func pinWallet(t *testing.T) string {
	t.Helper()
	t.Setenv(GenesisEnv, "")
	return filepath.Join(t.TempDir(), "tenant.key")
}

func TestFirstUsePinsTheNodeGenesisPrivately(t *testing.T) {
	wallet := pinWallet(t)
	got, notice, err := resolveGenesis(nodeA, wallet, "", false)
	if err != nil || got != nodeA || notice == "" {
		t.Fatalf("first use must pin and report, got %x %q %v", got, notice, err)
	}
	stored, pinned, err := readPin(wallet)
	if err != nil || !pinned || stored != nodeA {
		t.Fatalf("the pin must hold the node genesis, got %x %v %v", stored, pinned, err)
	}
	info, err := os.Stat(pinPath(wallet))
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("the pin must be mode 0600, got %v %v", info, err)
	}
	entries, _ := os.ReadDir(filepath.Dir(wallet))
	for _, e := range entries {
		if strings.Contains(e.Name(), ".tmp-") {
			t.Fatalf("a temporary file was left behind: %s", e.Name())
		}
	}
}

func TestLaterUseRefusesAnotherNodeGenesis(t *testing.T) {
	wallet := pinWallet(t)
	if _, _, err := resolveGenesis(nodeA, wallet, "", false); err != nil {
		t.Fatal(err)
	}
	if _, _, err := resolveGenesis(nodeB, wallet, "", false); err == nil {
		t.Fatal("a node reporting another genesis must be refused")
	}
	if _, notice, err := resolveGenesis(nodeA, wallet, "", false); err != nil || notice != "" {
		t.Fatalf("the same genesis passes without a notice, got %q %v", notice, err)
	}
}

func TestAcceptGenesisRepinsOnPurpose(t *testing.T) {
	wallet := pinWallet(t)
	if _, _, err := resolveGenesis(nodeA, wallet, "", false); err != nil {
		t.Fatal(err)
	}
	got, _, err := resolveGenesis(nodeB, wallet, "", true)
	if err != nil || got != nodeB {
		t.Fatalf("accept must re-pin to the node, got %x %v", got, err)
	}
	if stored, _, _ := readPin(wallet); stored != nodeB {
		t.Fatalf("the pin must move to the accepted genesis, got %x", stored)
	}
}

func TestNamedGenesisMustBeTheNodesAndThePinsUnlessAccepted(t *testing.T) {
	wallet := pinWallet(t)
	hexB := "0x" + strings.Repeat("bb", 32)
	if _, _, err := resolveGenesis(nodeA, wallet, hexB, false); err == nil {
		t.Fatal("a named genesis the node does not report must be refused")
	}
	hexA := "0x" + strings.Repeat("aa", 32)
	if _, _, err := resolveGenesis(nodeA, wallet, hexA, false); err != nil {
		t.Fatal(err)
	}
	if _, _, err := resolveGenesis(nodeB, wallet, hexB, false); err == nil {
		t.Fatal("a named genesis that differs from the pin must be refused without accept")
	}
}

func TestEnvironmentAndAttributeMustAgree(t *testing.T) {
	wallet := pinWallet(t)
	t.Setenv(GenesisEnv, "0x"+strings.Repeat("bb", 32))
	if _, _, err := resolveGenesis(nodeA, wallet, "0x"+strings.Repeat("aa", 32), false); err == nil ||
		!strings.Contains(err.Error(), "different genesis hashes") {
		t.Fatalf("attribute and environment that differ must be refused, got %v", err)
	}
}

func TestCorruptPinIsRefusedWithAHint(t *testing.T) {
	wallet := pinWallet(t)
	if err := os.WriteFile(pinPath(wallet), []byte("not a genesis\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := resolveGenesis(nodeA, wallet, "", false); err == nil || !strings.Contains(err.Error(), "delete it to pin again") {
		t.Fatalf("a corrupt pin must be refused with a hint, got %v", err)
	}
}

// submitsWithoutThePin lists the functions that call tenantclient.Submit
// without resolving the genesis through resolveGenesis first (EF4).
func submitsWithoutThePin(fset *token.FileSet, files []*ast.File) []string {
	var out []string
	for _, file := range files {
		for _, decl := range file.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Body == nil {
				continue
			}
			submits, pins := false, false
			ast.Inspect(fn.Body, func(n ast.Node) bool {
				call, ok := n.(*ast.CallExpr)
				if !ok {
					return true
				}
				switch f := call.Fun.(type) {
				case *ast.SelectorExpr:
					if x, ok := f.X.(*ast.Ident); ok && x.Name == "tenantclient" && f.Sel.Name == "Submit" {
						submits = true
					}
				case *ast.Ident:
					if f.Name == "resolveGenesis" {
						pins = true
					}
				}
				return true
			})
			if submits && !pins {
				out = append(out, fset.Position(fn.Pos()).String()+" "+fn.Name.Name)
			}
		}
	}
	sort.Strings(out)
	return out
}

func TestEverySubmitResolvesTheGenesisPin(t *testing.T) {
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
	if bad := submitsWithoutThePin(fset, files); len(bad) > 0 {
		t.Fatalf("these functions submit without resolving the genesis pin:\n%s", strings.Join(bad, "\n"))
	}
}

func TestTheSubmitGuardCatchesASubmitThatSkipsThePin(t *testing.T) {
	src := `package provider
func skips() { tenantclient.Submit(ctx, c, o) }
func pins() { resolveGenesis(n, w, "", false); tenantclient.Submit(ctx, c, o) }
`
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, "sample.go", src, 0)
	if err != nil {
		t.Fatal(err)
	}
	bad := submitsWithoutThePin(fset, []*ast.File{file})
	if len(bad) != 1 || !strings.HasSuffix(bad[0], " skips") {
		t.Fatalf("the guard should flag only skips, got %v", bad)
	}
}
