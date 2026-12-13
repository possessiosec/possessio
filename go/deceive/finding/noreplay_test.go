// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package finding

import (
	"go/parser"
	"go/token"
	"path/filepath"
	"strings"
	"testing"
)

// BK-G93, ST-464: o caminho da evidência até o achado não tem como reenviar requisição a lugar nenhum. A única
// reprodução da suíte é a avaliação em memória do patch (PatchCi); reproduzir contra um sistema é feito à mão,
// em laboratório isolado.
func TestFindingPackageCannotTalkToTheNetwork(t *testing.T) {
	files, _ := filepath.Glob("*.go")
	fs := token.NewFileSet()
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		ast, err := parser.ParseFile(fs, f, nil, parser.ImportsOnly)
		if err != nil {
			t.Fatal(err)
		}
		for _, im := range ast.Imports {
			p := strings.Trim(im.Path.Value, `"`)
			if p == "net" || strings.HasPrefix(p, "net/") || p == "os/exec" || p == "syscall" || p == "plugin" {
				t.Fatalf("%s imports %s", f, p)
			}
		}
	}
}
