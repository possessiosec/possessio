// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

// Package formalobs grava e confere os arquivos de observação que ligam um módulo ao modelo formal dele
// (formal/README.md, "Ligação com o código"). O teste do módulo pergunta a cada peça, em separado, o que ela diz de
// cada entrada, roda a decisão real sobre a mesma entrada e grava as duas coisas numa linha; formal/check.ts roda o
// oráculo do modelo (lake exe oracle <modo>) sobre o arquivo e exige a mesma decisão em toda linha.
//
// O arquivo versionado tem de ser o que o teste produz hoje: se o código ou as entradas mudarem, o teste falha até o
// arquivo ser regravado com POSSESSIO_WRITE_OBSERVATIONS=1, e a lane formal confere o arquivo novo com o modelo.
package formalobs

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Line é uma entrada observada: id estável, o que as peças disseram (obs) e o que o código decidiu (code).
type Line struct {
	ID   string         `json:"id"`
	Obs  map[string]any `json:"obs"`
	Code map[string]any `json:"code"`
}

// Check grava (com POSSESSIO_WRITE_OBSERVATIONS=1) ou confere spec/contract/<file>. depth é quantos níveis o
// pacote do teste fica abaixo da raiz do repositório; min é o mínimo de linhas que o arquivo precisa ter.
func Check(t testing.TB, depth int, file, source string, lines []Line, min int) {
	t.Helper()
	if len(lines) < min {
		t.Fatalf("esperava ao menos %d entradas observadas, foram %d", min, len(lines))
	}
	ids := map[string]bool{}
	var b bytes.Buffer
	b.WriteString("{\n \"$comment\": \"Gravado por " + source + ": o que as peças do módulo dizem de cada entrada e o que o código decidiu. Entrada de `lake exe oracle`. Não editar à mão.\",\n \"cases\": [\n")
	for i, l := range lines {
		if ids[l.ID] {
			t.Fatalf("id repetido: %s", l.ID)
		}
		ids[l.ID] = true
		j, err := json.Marshal(l)
		if err != nil {
			t.Fatal(err)
		}
		b.Write(j)
		if i < len(lines)-1 {
			b.WriteString(",")
		}
		b.WriteString("\n")
	}
	b.WriteString(" ]\n}\n")
	parts := []string{}
	for range depth {
		parts = append(parts, "..")
	}
	root, err := os.OpenRoot(filepath.Join(append(parts, "spec", "contract")...))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = root.Close() }()
	if os.Getenv("POSSESSIO_WRITE_OBSERVATIONS") == "1" {
		if err := root.WriteFile(file, b.Bytes(), 0o600); err != nil {
			t.Fatal(err)
		}
		t.Logf("%d entradas gravadas em spec/contract/%s", len(lines), file)
		return
	}
	have, err := root.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(have, b.Bytes()) {
		t.Fatalf("spec/contract/%s não é o que o código produz hoje; regrave com POSSESSIO_WRITE_OBSERVATIONS=1 e rode bun formal/check.ts (%s)", file, strings.TrimSpace(source))
	}
}
