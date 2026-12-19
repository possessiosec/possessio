// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

//go:build go1.25

package main

import (
	"os"
	"path/filepath"
)

// stateRoot é o diretório de estado aberto uma vez (os.Root): nenhum nome sai dele, e um link que leva para fora é
// recusado. Os níveis legados (BK-N11) compilam com toolchains sem os.Root e usam root_legacy.go.
type stateRoot = os.Root

func openStateRoot(dir string) (*stateRoot, error) { return os.OpenRoot(dir) }

// openInDir abre um arquivo passado pelo operador pela pasta que o contém (os.Root): o nome final não pode ser
// um link que leve para fora dessa pasta.
func openInDir(path string) (*os.File, error) {
	p := filepath.Clean(path)
	root, err := os.OpenRoot(filepath.Dir(p))
	if err != nil {
		return nil, err
	}
	defer func() { _ = root.Close() }() // o arquivo aberto continua válido
	return root.Open(filepath.Base(p))
}
