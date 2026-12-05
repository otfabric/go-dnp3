// SPDX-License-Identifier: MIT

package appframe

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"os/exec"
	"strings"
	"testing"
)

// deep calls f under n more frames.
func deep(n int, f func()) {
	if n == 0 {
		f()
		return
	}
	deep(n-1, f)
}

// TestInside: each function is true under its own frame only, at any
// depth, and false elsewhere: before and after it, under the other frame,
// and on a goroutine started under it (a false negative: Close then waits
// within its bound).
func TestInside(t *testing.T) {
	if InServe() || InObserve() {
		t.Fatal("true outside any frame")
	}
	var s, o, sDeep, oDeep, sInO, oInS bool
	Serve(func() { s, oInS = InServe(), InObserve() })
	Observe(func() { o, sInO = InObserve(), InServe() })
	Serve(func() { deep(2000, func() { sDeep = InServe() }) })
	Observe(func() { deep(2000, func() { oDeep = InObserve() }) })
	if !s || !o || !sDeep || !oDeep {
		t.Errorf("under its frame: Serve %v, Observe %v; 2000 frames deeper: %v, %v; want all true", s, o, sDeep, oDeep)
	}
	if sInO || oInS {
		t.Errorf("InServe under Observe %v, InObserve under Serve %v; want false", sInO, oInS)
	}
	s = false
	deep(500, func() { Serve(func() { s = InServe() }) })
	if !s {
		t.Error("InServe under Serve called 500 frames deep = false")
	}
	if InServe() || InObserve() {
		t.Error("true after the frame returned")
	}
	other := make(chan bool)
	Serve(func() { go func() { other <- InServe() }() })
	if <-other {
		t.Error("InServe on a goroutine started under Serve")
	}
}

// TestFramesNotInlined pins the frames the functions look for: Serve and
// Observe carry //go:noinline, and TestInside passes when the compiler
// inlines nothing (-gcflags=all=-l, in a child go test) as well as with its
// default inlining.
func TestFramesNotInlined(t *testing.T) {
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, "appframe.go", nil, parser.ParseComments)
	if err != nil {
		t.Fatal(err)
	}
	found := map[string]bool{}
	for _, d := range f.Decls {
		fd, ok := d.(*ast.FuncDecl)
		if !ok || fd.Recv != nil || (fd.Name.Name != "Serve" && fd.Name.Name != "Observe") {
			continue
		}
		found[fd.Name.Name] = true
		if fd.Doc == nil || !hasDirective(fd.Doc, "//go:noinline") {
			t.Errorf("%s has no //go:noinline directive", fd.Name.Name)
		}
	}
	if !found["Serve"] || !found["Observe"] {
		t.Fatalf("frames found %v, want Serve and Observe", found)
	}
	if os.Getenv("APPFRAME_CHILD") != "" || testing.Short() {
		return
	}
	cmd := exec.Command("go", "test", "-count=1", "-gcflags=all=-l", "-run", "^TestInside$", ".")
	cmd.Env = append(os.Environ(), "APPFRAME_CHILD=1")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Errorf("TestInside without inlining: %v\n%s", err, out)
	}
}

func hasDirective(g *ast.CommentGroup, d string) bool {
	for _, c := range g.List {
		if strings.TrimSpace(c.Text) == d {
			return true
		}
	}
	return false
}
