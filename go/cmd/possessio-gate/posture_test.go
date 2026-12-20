// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"possessiosec.com/possessio/go/challenge"
)

func paranoiaValue(t *testing.T, root string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Clean(filepath.Join(root, "current", "envoy", "possessio", "l7", "paranoia")))
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(b))
}

// Instalação sem plano de controle: sem camada de runtime, o desafio contava como sob ataque para sempre e
// desafiava todo pedido (achado no ensaio amd64). O gate publica a postura da configuração uma vez.
func TestSeedPostureWritesConfiguredPostureWhenAbsent(t *testing.T) {
	root := t.TempDir()
	wrote, err := seedPosture(root, false)
	if err != nil || !wrote {
		t.Fatalf("seedPosture = %v, %v; quer true, nil", wrote, err)
	}
	if v := paranoiaValue(t, root); v != "0" {
		t.Fatalf("paranoia = %q, quer 0 (postura normal da configuração)", v)
	}
	p := &challenge.RuntimeLayer{Root: root, Clock: time.Now}
	if p.UnderAttack() {
		t.Fatal("com a camada publicada a postura normal não pode contar como ataque")
	}
}

func TestSeedPostureHonoursStaticParanoia(t *testing.T) {
	root := t.TempDir()
	if _, err := seedPosture(root, true); err != nil {
		t.Fatal(err)
	}
	if v := paranoiaValue(t, root); v != "100" {
		t.Fatalf("paranoia = %q, quer 100 (configuração em paranoia)", v)
	}
}

// Uma camada que já existe (do sync, do operador ou de uma partida anterior) nunca é trocada na partida.
func TestSeedPostureKeepsExistingLayer(t *testing.T) {
	root := t.TempDir()
	if _, err := seedPosture(root, true); err != nil {
		t.Fatal(err)
	}
	wrote, err := seedPosture(root, false)
	if err != nil || wrote {
		t.Fatalf("seedPosture sobre camada existente = %v, %v; quer false, nil", wrote, err)
	}
	if v := paranoiaValue(t, root); v != "100" {
		t.Fatalf("paranoia = %q: a camada existente foi trocada", v)
	}
}

func TestSeedPostureWithoutRootDoesNothing(t *testing.T) {
	if wrote, err := seedPosture("", false); err != nil || wrote {
		t.Fatalf("seedPosture sem raiz = %v, %v; quer false, nil", wrote, err)
	}
}

// Ensaio do simulador de operador (v0.1.18): sem group_add 1729, o lchown da camada voltava EPERM e o aviso não dizia o
// que fazer. A dica nomeia o uid, os grupos e a correção; para outros erros não diz nada.
func TestPostureHintNamesGroupFix(t *testing.T) {
	err := fmt.Errorf("lchownat v-1/envoy: %w", fs.ErrPermission)
	h := postureHint(err, 65532, 65532, []int{65532})
	for _, want := range []string{"uid 65532", "1729", "group_add"} {
		if !strings.Contains(h, want) {
			t.Fatalf("dica %q sem %q", h, want)
		}
	}
	if h := postureHint(fs.ErrNotExist, 65532, 65532, nil); h != "" {
		t.Fatalf("dica para erro que não é de permissão: %q", h)
	}
}
