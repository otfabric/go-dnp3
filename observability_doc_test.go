// SPDX-License-Identifier: MIT

package dnp3

import (
	"bufio"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// logEntry is one log entry of the library: its level and message, the
// keys of its fields and the side that writes it.
type logEntry struct {
	keys  []string
	sides map[string]bool
}

// logMethods are the methods of internal/logx.Logger that write an entry,
// and the index of their message argument.
var logMethods = map[string]int{
	"Debug": 0, "Info": 0, "Warn": 0, "Error": 0,
	"DebugContext": 1, "WarnContext": 1,
}

// TestObservabilityEntries checks the table of log entries of
// OBSERVABILITY.md against the code, in both directions: every entry the
// library writes is a row with the same level, message, side and fields,
// and every row is an entry the library writes.
func TestObservabilityEntries(t *testing.T) {
	code := codeLogEntries(t, ".")
	if len(code) < 100 {
		t.Fatalf("found %d log entries in the code; the extraction is broken", len(code))
	}
	doc := docLogEntries(t, "OBSERVABILITY.md")
	for _, id := range slices.Sorted(mapKeys(code)) {
		c := code[id]
		d, ok := doc[id]
		level, msg, _ := strings.Cut(id, "\x00")
		want := fmt.Sprintf("| %s | %s | `%s` | %s | |", level, side(c.sides), msg, backticked(c.keys))
		if !ok {
			t.Errorf("OBSERVABILITY.md has no row for an entry of the code; add:\n%s", want)
			continue
		}
		if !slices.Equal(c.keys, d.keys) || side(c.sides) != side(d.sides) {
			t.Errorf("OBSERVABILITY.md row of %s %q: side %s, fields %v; the code: side %s, fields %v\n%s",
				level, msg, side(d.sides), d.keys, side(c.sides), c.keys, want)
		}
	}
	for _, id := range slices.Sorted(mapKeys(doc)) {
		if _, ok := code[id]; !ok {
			level, msg, _ := strings.Cut(id, "\x00")
			t.Errorf("OBSERVABILITY.md lists %s %q, which the code does not write", level, msg)
		}
	}
}

func mapKeys[V any](m map[string]V) func(func(string) bool) {
	return func(yield func(string) bool) {
		for k := range m {
			if !yield(k) {
				return
			}
		}
	}
}

func side(s map[string]bool) string {
	switch {
	case s["both"] || s["master"] && s["outstation"]:
		return "both"
	case s["master"]:
		return "master"
	case s["outstation"]:
		return "outstation"
	}
	return "?"
}

func backticked(keys []string) string {
	q := make([]string, len(keys))
	for i, k := range keys {
		q[i] = "`" + k + "`"
	}
	return strings.Join(q, ", ")
}

// docLogEntries reads the rows of the tables under "### Entries":
// | Level | Side | Message | Fields | Notes |, one message per row.
func docLogEntries(t *testing.T, path string) map[string]*logEntry {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	tick := regexp.MustCompile("`([^`]*)`")
	entries := map[string]*logEntry{}
	in := false
	sc := bufio.NewScanner(f)
	for n := 1; sc.Scan(); n++ {
		line := sc.Text()
		switch {
		case line == "### Entries":
			in = true
			continue
		case strings.HasPrefix(line, "## "):
			in = false
		}
		if !in || !strings.HasPrefix(line, "| ") {
			continue
		}
		cells := strings.Split(strings.TrimSuffix(strings.TrimPrefix(line, "|"), "|"), "|")
		if len(cells) != 5 {
			t.Fatalf("%s:%d: a row of the entries has %d cells, want 5 (Level, Side, Message, Fields, Notes)", path, n, len(cells))
		}
		level, sd, msg, fields := strings.TrimSpace(cells[0]), strings.TrimSpace(cells[1]), strings.TrimSpace(cells[2]), cells[3]
		if level == "Level" {
			continue
		}
		if !strings.HasPrefix(msg, "`") || !strings.HasSuffix(msg, "`") || strings.Count(msg, "`") != 2 {
			t.Fatalf("%s:%d: the message cell must be one message in backticks: %s", path, n, msg)
		}
		id := level + "\x00" + strings.Trim(msg, "`")
		if _, dup := entries[id]; dup {
			t.Errorf("%s:%d: %s %s listed twice", path, n, level, msg)
		}
		e := &logEntry{sides: map[string]bool{sd: true}}
		for _, m := range tick.FindAllStringSubmatch(fields, -1) {
			e.keys = append(e.keys, m[1])
		}
		slices.Sort(e.keys)
		entries[id] = e
	}
	if err := sc.Err(); err != nil {
		t.Fatal(err)
	}
	return entries
}

// codeLogEntries extracts the log entries from the library's code: the
// calls of logMethods with a constant message. A message that is a
// parameter of the function that logs it is passed through (the logger's
// own wrappers); a message that is a variable set from a call of a
// function of the package is each constant string that function returns.
func codeLogEntries(t *testing.T, root string) map[string]*logEntry {
	t.Helper()
	skip := map[string]bool{"examples": true, "testdata": true, "interop": true, "e2e": true,
		filepath.Join("internal", "cmd"): true, filepath.Join("internal", "capture"): true, filepath.Join("internal", "leaktest"): true}
	pkgs := map[string][]*ast.File{}
	fset := token.NewFileSet()
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if p != root && (strings.HasPrefix(d.Name(), ".") || skip[p]) {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") {
			return nil
		}
		f, err := parser.ParseFile(fset, p, nil, 0)
		if err != nil {
			return err
		}
		pkgs[filepath.Dir(p)] = append(pkgs[filepath.Dir(p)], f)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	entries := map[string]*logEntry{}
	for dir, files := range pkgs {
		sd := "both"
		switch strings.Split(filepath.ToSlash(dir), "/")[0] {
		case "client":
			sd = "master"
		case "server":
			sd = "outstation"
		}
		consts, funcs := map[string]string{}, map[string]*ast.FuncDecl{}
		for _, f := range files {
			for _, decl := range f.Decls {
				switch d := decl.(type) {
				case *ast.FuncDecl:
					funcs[d.Name.Name] = d
				case *ast.GenDecl:
					if d.Tok != token.CONST {
						continue
					}
					for _, spec := range d.Specs {
						vs := spec.(*ast.ValueSpec)
						for i, name := range vs.Names {
							if i < len(vs.Values) {
								if s, ok := stringLit(vs.Values[i]); ok {
									consts[name.Name] = s
								}
							}
						}
					}
				}
			}
		}
		for _, f := range files {
			for _, decl := range f.Decls {
				fn, ok := decl.(*ast.FuncDecl)
				if !ok || fn.Body == nil {
					continue
				}
				ast.Inspect(fn.Body, func(n ast.Node) bool {
					call, ok := n.(*ast.CallExpr)
					if !ok {
						return true
					}
					sel, ok := call.Fun.(*ast.SelectorExpr)
					if !ok {
						return true
					}
					at, ok := logMethods[sel.Sel.Name]
					if !ok || len(call.Args) <= at || !isLogger(sel.X) {
						return true
					}
					pos := fset.Position(call.Pos())
					msgs, passThrough := messages(t, call.Args[at], fn, consts, funcs, pos)
					if passThrough {
						return true
					}
					var keys []string
					for i := at + 1; i < len(call.Args); i += 2 {
						if call.Ellipsis.IsValid() && i == len(call.Args)-1 {
							t.Fatalf("%s: fields passed through (%s...) in a log entry with a constant message", pos, typeName(call.Args[i]))
						}
						k, ok := stringLit(call.Args[i])
						if !ok {
							t.Fatalf("%s: a field key that is not a constant string: %s", pos, typeName(call.Args[i]))
						}
						keys = append(keys, k)
					}
					level := strings.ToLower(strings.TrimSuffix(sel.Sel.Name, "Context"))
					for _, m := range msgs {
						id := level + "\x00" + m
						e := entries[id]
						if e == nil {
							e = &logEntry{sides: map[string]bool{}}
							entries[id] = e
						}
						e.sides[sd] = true
						for _, k := range keys {
							if !slices.Contains(e.keys, k) {
								e.keys = append(e.keys, k)
							}
						}
						slices.Sort(e.keys)
					}
					return true
				})
			}
		}
	}
	return entries
}

// messages resolves the message argument of a log call.
func messages(t *testing.T, arg ast.Expr, fn *ast.FuncDecl, consts map[string]string, funcs map[string]*ast.FuncDecl, pos token.Position) (msgs []string, passThrough bool) {
	t.Helper()
	if s, ok := stringLit(arg); ok {
		return []string{s}, false
	}
	id, ok := arg.(*ast.Ident)
	if !ok {
		t.Fatalf("%s: a log message that is neither a constant nor a variable: %s", pos, typeName(arg))
	}
	if s, ok := consts[id.Name]; ok {
		return []string{s}, false
	}
	for _, field := range fn.Type.Params.List {
		for _, name := range field.Names {
			if name.Name == id.Name {
				return nil, true
			}
		}
	}
	// A variable set from a call: msg := c.f(...).
	var callee string
	ast.Inspect(fn.Body, func(n ast.Node) bool {
		as, ok := n.(*ast.AssignStmt)
		if !ok || len(as.Lhs) != 1 || len(as.Rhs) != 1 {
			return true
		}
		if lhs, ok := as.Lhs[0].(*ast.Ident); !ok || lhs.Name != id.Name {
			return true
		}
		if call, ok := as.Rhs[0].(*ast.CallExpr); ok {
			switch f := call.Fun.(type) {
			case *ast.Ident:
				callee = f.Name
			case *ast.SelectorExpr:
				callee = f.Sel.Name
			}
		}
		return true
	})
	g := funcs[callee]
	if g == nil || g.Type.Results == nil {
		t.Fatalf("%s: cannot resolve the log message %s", pos, id.Name)
	}
	results := map[string]bool{}
	for _, field := range g.Type.Results.List {
		for _, name := range field.Names {
			results[name.Name] = true
		}
	}
	add := func(e ast.Expr) {
		if s, ok := stringLit(e); ok && s != "" {
			msgs = append(msgs, s)
		}
	}
	ast.Inspect(g.Body, func(n ast.Node) bool {
		switch s := n.(type) {
		case *ast.ReturnStmt:
			if len(s.Results) == 1 {
				add(s.Results[0])
			}
		case *ast.AssignStmt:
			for i, lhs := range s.Lhs {
				if l, ok := lhs.(*ast.Ident); ok && results[l.Name] && i < len(s.Rhs) {
					add(s.Rhs[i])
				}
			}
		}
		return true
	})
	if len(msgs) == 0 {
		t.Fatalf("%s: the log message %s from %s has no constant value", pos, id.Name, callee)
	}
	return msgs, false
}

// isLogger reports whether x names a logger by the library's convention:
// a variable or field log, Log or l.
func isLogger(x ast.Expr) bool {
	var name string
	switch v := x.(type) {
	case *ast.Ident:
		name = v.Name
	case *ast.SelectorExpr:
		name = v.Sel.Name
	}
	return name == "log" || name == "Log" || name == "l"
}

func stringLit(e ast.Expr) (string, bool) {
	b, ok := e.(*ast.BasicLit)
	if !ok || b.Kind != token.STRING {
		return "", false
	}
	s, err := strconv.Unquote(b.Value)
	return s, err == nil
}

func typeName(e ast.Expr) string { return fmt.Sprintf("%T", e) }
