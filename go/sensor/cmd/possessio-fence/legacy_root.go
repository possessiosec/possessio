// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"errors"
	"os"
	"path/filepath"
)

// legacyRoot é o diretório de estado dos níveis legados (BK-N11: Linux 2.6.32 com Go 1.23, Windows 7 com Go 1.20),
// que não têm os.Root: só um nome simples dentro do diretório, e nenhum link, nem mesmo um que fique dentro dele
// (mais estrito que os.Root). Compila em todo toolchain, para o teste rodar também na CI; root_legacy.go o usa
// como stateRoot abaixo de Go 1.25.
type legacyRoot struct{ dir string }

var errLinkInState = errors.New("link no diretório de estado: recusado")

func openLegacyRoot(dir string) (*legacyRoot, error) {
	d := filepath.Clean(dir)
	fi, err := os.Stat(d)
	if err != nil {
		return nil, err
	}
	if !fi.IsDir() {
		return nil, &os.PathError{Op: "openroot", Path: d, Err: errors.New("não é diretório")}
	}
	return &legacyRoot{dir: d}, nil
}

// path devolve o caminho de name dentro do diretório, ou erro se name não é um nome simples ou é um link.
func (r *legacyRoot) path(op, name string) (string, error) {
	if name == "" || name == "." || name == ".." || name != filepath.Base(name) {
		return "", &os.PathError{Op: op, Path: name, Err: os.ErrInvalid}
	}
	p := filepath.Join(r.dir, name)
	if fi, err := os.Lstat(p); err == nil && fi.Mode()&os.ModeSymlink != 0 {
		return "", &os.PathError{Op: op, Path: name, Err: errLinkInState}
	}
	return p, nil
}

func (r *legacyRoot) OpenFile(name string, flag int, perm os.FileMode) (*os.File, error) {
	p, err := r.path("open", name)
	if err != nil {
		return nil, err
	}
	return os.OpenFile(filepath.Clean(p), flag, perm)
}

func (r *legacyRoot) Stat(name string) (os.FileInfo, error) {
	p, err := r.path("stat", name)
	if err != nil {
		return nil, err
	}
	return os.Stat(p)
}

func (r *legacyRoot) Remove(name string) error {
	p, err := r.path("remove", name)
	if err != nil {
		return err
	}
	return os.Remove(p)
}

func (r *legacyRoot) ReadFile(name string) ([]byte, error) {
	p, err := r.path("read", name)
	if err != nil {
		return nil, err
	}
	return os.ReadFile(filepath.Clean(p))
}

func (r *legacyRoot) WriteFile(name string, data []byte, perm os.FileMode) error {
	p, err := r.path("write", name)
	if err != nil {
		return err
	}
	return os.WriteFile(p, data, perm)
}

func (r *legacyRoot) Rename(oldname, newname string) error {
	o, err := r.path("rename", oldname)
	if err != nil {
		return err
	}
	n, err := r.path("rename", newname)
	if err != nil {
		return err
	}
	return os.Rename(o, n)
}

func (r *legacyRoot) Close() error { return nil }

// legacyOpenInDir abre um arquivo passado pelo operador recusando um nome final que seja link.
func legacyOpenInDir(path string) (*os.File, error) {
	r, err := openLegacyRoot(filepath.Dir(filepath.Clean(path)))
	if err != nil {
		return nil, err
	}
	return r.OpenFile(filepath.Base(filepath.Clean(path)), os.O_RDONLY, 0)
}
