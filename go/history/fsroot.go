// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package history

import (
	"io/fs"
	"os"
	"path/filepath"
)

// Acesso a arquivo sempre pela raiz do diretório (os.Root): o nome final não sai do diretório nem segue link
// simbólico para fora dele. Os caminhos vêm da configuração ou da linha de comando do operador.

func split(path string) (string, string, error) {
	abs, err := filepath.Abs(filepath.Clean(path))
	if err != nil {
		return "", "", err
	}
	return filepath.Dir(abs), filepath.Base(abs), nil
}

func inRoot(path string, f func(r *os.Root, name string) error) error {
	dir, name, err := split(path)
	if err != nil {
		return err
	}
	r, err := os.OpenRoot(dir)
	if err != nil {
		return err
	}
	defer func() { _ = r.Close() }() // raiz só usada aqui; o erro que importa é o da operação
	return f(r, name)
}

// ReadFileAt lê um arquivo pela raiz do diretório dele.
func ReadFileAt(path string) ([]byte, error) {
	var b []byte
	err := inRoot(path, func(r *os.Root, name string) (err error) { b, err = r.ReadFile(name); return err })
	return b, err
}

// WriteFileAt grava um arquivo pela raiz do diretório dele.
func WriteFileAt(path string, b []byte, perm fs.FileMode) error {
	return inRoot(path, func(r *os.Root, name string) error { return r.WriteFile(name, b, perm) })
}

// CreateExclusive cria um arquivo novo (falha se já existe) pela raiz do diretório dele.
func CreateExclusive(path string, perm fs.FileMode) (*os.File, error) {
	var f *os.File
	err := inRoot(path, func(r *os.Root, name string) (err error) {
		f, err = r.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, perm)
		return err
	})
	return f, err
}

// AppendAt abre um arquivo para acréscimo (criando com perm) pela raiz do diretório dele.
func AppendAt(path string, perm fs.FileMode) (*os.File, error) {
	var f *os.File
	err := inRoot(path, func(r *os.Root, name string) (err error) {
		f, err = r.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_APPEND, perm)
		return err
	})
	return f, err
}

// StatAt e RemoveAt fazem o mesmo para Stat e Remove.
func StatAt(path string) (fs.FileInfo, error) {
	var st fs.FileInfo
	err := inRoot(path, func(r *os.Root, name string) (err error) { st, err = r.Stat(name); return err })
	return st, err
}

// RemoveAt remove um arquivo pela raiz do diretório dele.
func RemoveAt(path string) error {
	return inRoot(path, func(r *os.Root, name string) error { return r.Remove(name) })
}

// MkdirAllAt cria o diretório (e os pais) com perm.
func MkdirAllAt(path string, perm fs.FileMode) error {
	return inRoot(path, func(r *os.Root, name string) error { return r.MkdirAll(name, perm) })
}
