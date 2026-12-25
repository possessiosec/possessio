// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"go/ast"
	"go/parser"
	"go/token"
	"testing"
)

// ST-1196, BK-CD82: "operator" is handled before any configuration of the
// service is read. devices.sh runs it with an invalid public origin, which
// stops an older image (that ignores the arguments) before it touches the
// database; the new one must answer through operatorCommand instead. So the
// first statement of main is the branch that calls operatorCommand and exits,
// and nothing before it reads the environment.
func TestOperatorRunsBeforeTheServiceConfiguration(t *testing.T) {
	f, err := parser.ParseFile(token.NewFileSet(), "main.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	var main *ast.FuncDecl
	for _, d := range f.Decls {
		if fn, ok := d.(*ast.FuncDecl); ok && fn.Name.Name == "main" && fn.Recv == nil {
			main = fn
		}
	}
	if main == nil || len(main.Body.List) == 0 {
		t.Fatal("main not found")
	}
	first, ok := main.Body.List[0].(*ast.IfStmt)
	calls := map[string]bool{}
	if ok {
		ast.Inspect(first.Body, func(n ast.Node) bool {
			if c, ok := n.(*ast.CallExpr); ok {
				switch fn := c.Fun.(type) {
				case *ast.Ident:
					calls[fn.Name] = true
				case *ast.SelectorExpr:
					calls[fn.Sel.Name] = true
				}
			}
			return true
		})
	}
	if !ok || !calls["operatorCommand"] || !calls["Exit"] {
		t.Fatalf("the first statement of main must handle \"operator\" and exit; calls: %v", calls)
	}
}
