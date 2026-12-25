package main

import (
	"go/ast"
	"go/parser"
	"go/token"
	"testing"
)

// The start must reserve the queues in startOrder's order before the node starts (a change that drops
// the call would otherwise pass every other test, since startOrder alone is still correct). This reads run's
// source: the startOrder call must come before the node's Start, and both must be in run.
func TestRunReservesInStartOrderBeforeTheNodeStarts(t *testing.T) {
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, "main.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	var runBody *ast.BlockStmt
	for _, d := range f.Decls {
		if fd, ok := d.(*ast.FuncDecl); ok && fd.Name.Name == "run" {
			runBody = fd.Body
		}
	}
	if runBody == nil {
		t.Fatal("run not found in main.go")
	}
	var orderAt, startAt token.Pos
	ast.Inspect(runBody, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		switch fn := call.Fun.(type) {
		case *ast.Ident:
			if fn.Name == "startOrder" && orderAt == 0 {
				orderAt = call.Pos()
			}
		case *ast.SelectorExpr:
			if fn.Sel.Name == "Start" && startAt == 0 {
				startAt = call.Pos()
			}
		}
		return true
	})
	if orderAt == 0 {
		t.Fatal("run no longer calls startOrder: the queues would be reserved in no defined order")
	}
	if startAt == 0 {
		t.Fatal("run no longer starts the node")
	}
	if orderAt > startAt {
		t.Fatal("startOrder is called after the node starts; the queues must be reserved first")
	}
}
