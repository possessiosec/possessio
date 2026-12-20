// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"errors"
	"fmt"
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

// postureHint diz ao operador o que fazer quando a postura inicial não pôde ser publicada por falta de permissão: o
// gate troca o grupo de cada entrada da camada para o grupo da raiz (possessio-l7, 1729 por padrão), e o kernel só
// deixa trocar para um grupo de que o processo é membro. Sem o grupo no contêiner (group_add), a camada não nasce e a
// borda desafia todo pedido (429). Vazio para os outros erros.
func postureHint(err error, uid, gid int, groups []int) string {
	if !errors.Is(err, fs.ErrPermission) {
		return ""
	}
	return fmt.Sprintf("; o gate roda como uid %d gid %d grupos %v e precisa ser membro do grupo dono da raiz da camada"+
		" (possessio-l7, 1729 por padrão): ponha group_add: [\"1729\"] no serviço gate do compose e suba de novo", uid, gid, groups)
}
