// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"

	"possessiosec.com/possessio/go/l7"
)

// seedPosture publica a postura da configuração (challenge.posture) na camada de runtime do possessio-l7 quando a
// camada ainda não existe. Sem plano de controle ninguém mais a escreve, e camada ausente conta como sob ataque
// (challenge.RuntimeLayer): uma instalação nova desafiava todo pedido para sempre. Uma camada que já existe (do sync,
// do operador ou de uma partida anterior) nunca é trocada aqui. Devolve true quando escreveu.
func seedPosture(root string, attack bool) (bool, error) {
	if root == "" {
		return false, nil
	}
	// A camada é procurada dentro da raiz aberta (os.Root): o nome "current" nunca sai dela.
	r, err := os.OpenRoot(filepath.Clean(root))
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return false, err
	}
	if r != nil {
		_, err = r.Lstat("current")
		_ = r.Close() // só leitura de metadados
		if err == nil {
			return false, nil
		} else if !errors.Is(err, fs.ErrNotExist) {
			return false, err
		}
	}
	posture := l7.Normal
	if attack {
		posture = l7.Paranoia
	}
	return true, l7.WriteRuntime(root, posture, l7.Reference(l7.Paranoia))
}
