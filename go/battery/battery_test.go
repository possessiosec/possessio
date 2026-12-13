// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

// Package battery é a bateria ofensiva dos módulos Go da suíte: cada caso é um ataque contra a API pública de um
// módulo (o mesmo código que roda em produção), com o resultado esperado pela spec e o obtido. Um caso que falha
// é um achado: a bateria inteira falha e o relatório marca o caso.
//
//	go test ./battery/                                     # roda tudo
//	POSSESSIO_BATTERY_OUT=/tmp/b.json go test ./battery/   # e grava o resultado para docs/integ
//
// Os casos ficam em um arquivo por módulo (waf_test.go, telemetry_test.go, ...). Cada um registra os seus com
// register() num init().
package battery

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"testing"
)

// Case é um ataque. Run devolve o que foi observado (uma linha curta, sem segredo) e se isso é o que a spec manda.
type Case struct {
	ID       string // BAT-<MÓDULO>-NN
	Module   string // waf, telemetry, cpsync, adapter, gate, hardening, pki, enroll, deceive...
	Attack   string // o que o atacante faz, em pt-BR
	Threat   string // ST-NN ou achado (A1, A2, A3)
	Expected string // o que a spec manda, curto ("recusa", "detecta", "403 ...")
	Run      func(t *testing.T) (obtained string, ok bool)
}

var (
	mu    sync.Mutex
	cases []Case
)

func register(cs ...Case) {
	mu.Lock()
	defer mu.Unlock()
	cases = append(cases, cs...)
}

type result struct {
	ID       string `json:"id"`
	Module   string `json:"module"`
	Attack   string `json:"attack"`
	Threat   string `json:"threat"`
	Expected string `json:"expected"`
	Obtained string `json:"obtained"`
	Pass     bool   `json:"pass"`
}

func TestBattery(t *testing.T) {
	sort.SliceStable(cases, func(i, j int) bool { return cases[i].ID < cases[j].ID })
	seen := map[string]bool{}
	var out []result
	for _, c := range cases {
		if seen[c.ID] {
			t.Fatalf("ID repetido na bateria: %s", c.ID)
		}
		seen[c.ID] = true
		c := c
		r := result{ID: c.ID, Module: c.Module, Attack: c.Attack, Threat: c.Threat, Expected: c.Expected}
		t.Run(c.ID, func(t *testing.T) {
			defer func() {
				if p := recover(); p != nil {
					r.Obtained, r.Pass = fmt.Sprintf("pânico: %v", p), false
					t.Errorf("%s: pânico: %v", c.ID, p)
				}
			}()
			r.Obtained, r.Pass = c.Run(t)
			if !r.Pass {
				t.Errorf("%s (%s): esperado %q, obtido %q", c.ID, c.Attack, c.Expected, r.Obtained)
			}
		})
		out = append(out, r)
	}
	if p := os.Getenv("POSSESSIO_BATTERY_OUT"); p != "" {
		b, _ := json.MarshalIndent(out, "", "  ")
		// O relatório vai para o arquivo pedido em POSSESSIO_BATTERY_OUT, gravado por os.Root aberto no
		// diretório dele: o nome não sai desse diretório.
		root, err := os.OpenRoot(filepath.Dir(p))
		if err != nil {
			t.Fatal(err)
		}
		if err := root.WriteFile(filepath.Base(p), append(b, '\n'), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := root.Close(); err != nil {
			t.Fatal(err)
		}
	}
}
