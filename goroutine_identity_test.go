// SPDX-License-Identifier: MIT

package dnp3_test

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"strings"
	"testing"
)

// TestNoGoroutineIdentity (C4): no library code recognises a goroutine by
// an identifier of it. It parses every non-test Go file of the module and
// reports each call of runtime.Stack outside the leak-check helper
// (internal/leaktest prints stacks, it recognises nothing) and each use
// of a function that returns a goroutine's ID. A Close called from a
// callback recognises its caller by the frame it runs under
// (internal/appframe, runtime.Callers), the only stack the module reads.
// Before v1.24.0 Close parsed the goroutine's ID from runtime.Stack.
func TestNoGoroutineIdentity(t *testing.T) {
	fset := token.NewFileSet()
	var sites []string
	err := filepath.WalkDir(".", func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			switch d.Name() {
			case "testdata", ".git", "examples":
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") ||
			strings.HasPrefix(filepath.ToSlash(path), "internal/leaktest/") {
			return nil
		}
		f, err := parser.ParseFile(fset, path, nil, 0)
		if err != nil {
			return err
		}
		ast.Inspect(f, func(n ast.Node) bool {
			sel, ok := n.(*ast.SelectorExpr)
			if ok {
				if x, isIdent := sel.X.(*ast.Ident); isIdent && x.Name == "runtime" && sel.Sel.Name == "Stack" {
					sites = append(sites, fset.Position(sel.Pos()).String()+": runtime.Stack")
				}
				if strings.EqualFold(sel.Sel.Name, "GoID") {
					sites = append(sites, fset.Position(sel.Pos()).String()+": "+sel.Sel.Name)
				}
			}
			if call, isCall := n.(*ast.CallExpr); isCall {
				if id, isIdent := call.Fun.(*ast.Ident); isIdent && strings.EqualFold(id.Name, "GoID") {
					sites = append(sites, fset.Position(id.Pos()).String()+": "+id.Name+"()")
				}
			}
			if fd, isFunc := n.(*ast.FuncDecl); isFunc && strings.EqualFold(fd.Name.Name, "GoID") {
				sites = append(sites, fset.Position(fd.Pos()).String()+": func "+fd.Name.Name)
			}
			return true
		})
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(sites) > 0 {
		t.Errorf("library code recognises goroutines by goroutine ID parsed from runtime.Stack (%d sites):\n%s",
			len(sites), strings.Join(sites, "\n"))
	}
}
