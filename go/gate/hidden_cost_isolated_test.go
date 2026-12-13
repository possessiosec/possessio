// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

//go:build isolated

package gate

// Testes de custo medidos em tempo de parede. Com a build tag isolated eles saem da rodada paralela da lane go
// (go test -race ./... com vários pacotes ao mesmo tempo, onde a disputa de CPU, e não o gate, decide o tempo) e
// rodam sozinhos logo depois: go test -tags isolated -p 1 -count=1 -run '^(...)$'. A lane conta os testes que
// passaram contra os declarados aqui: teste que não rodou reprova.

import (
	"encoding/base64"
	"fmt"
	"strconv"
	"strings"
	"testing"
	"time"
)

const (
	costWarmup = 5                     // Check descartados antes de medir (cache, alocação inicial)
	costRuns   = 20                    // Check medidos; o custo é a média
	costCeil   = 10 * time.Millisecond // teto por pedido; o timeout do ext_authz é 250 ms
)

// avgCost roda f costWarmup vezes sem medir e devolve a média de costRuns execuções.
func avgCost(f func()) time.Duration {
	for range costWarmup {
		f()
	}
	st := time.Now()
	for range costRuns {
		f()
	}
	return time.Since(st) / costRuns
}

// costlyUnauthenticated é o pedido sem credencial mais caro de varrer: 30 KiB de cabeçalho e 64 KiB de corpo
// com base64, escapes \u e %XX em toda parte.
func costlyUnauthenticated() *CheckRequest {
	var hb, bb strings.Builder
	for i := 0; hb.Len() < 30_000; i++ {
		fmt.Fprintf(&hb, "%sa.%s.%%%02x,", strconv.Itoa(i), base64.RawURLEncoding.EncodeToString([]byte(`{"x":"`+strconv.Itoa(i)+`A"}`)), i%256)
	}
	for i := 0; bb.Len() < 65_000; i++ {
		fmt.Fprintf(&bb, "%sa.%s.\\u0041%%41 ", strconv.Itoa(i), base64.RawURLEncoding.EncodeToString([]byte(`{"y":"`+strconv.Itoa(i)+`B"}`)))
	}
	r := withBody(bare("POST", "/v1/files/up"), "application/json", []byte(bb.String()))
	r.Headers["x-junk"] = []string{hb.String()}
	return r
}

// spin ocupa a CPU por d (custo artificial que imita uma regressão no gate).
func spin(d time.Duration) {
	for st := time.Now(); time.Since(st) < d; {
	}
}

// R4-11 (DoS de CPU). Antes do ramo, um pedido sem credencial custava microssegundos. Agora todo pedido, antes de
// qualquer checagem, passa o regex NFA em até 256 KiB (cabeçalhos) + 256 KiB (corpo e decodificações).
func TestHiddenMoreScanCPUCostUnauthenticated(t *testing.T) {
	f := r4(t, "enforce", false)
	plain := bare("POST", "/v1/files/up")
	base := avgCost(func() { f.g.Check(plain) })
	r := costlyUnauthenticated()
	var d Decision
	per := avgCost(func() { d = f.g.Check(r) })
	t.Logf("sem corpo: %v; 30 KiB cabeçalho + 64 KiB corpo: %v (%s %q)", base, per, d.Kind, d.Reason)
	if per > costCeil {
		t.Errorf("pedido sem credencial custa %v de CPU no gate (%.0fx o pedido vazio); timeout do ext_authz é 250 ms", per, float64(per)/float64(base))
	}
}

// A medição pega regressão: o mesmo pedido com 15 ms a mais por Check passa do teto.
func TestHiddenMoreScanCPUCostDetectsRegression(t *testing.T) {
	f := r4(t, "enforce", false)
	r := costlyUnauthenticated()
	per := avgCost(func() { f.g.Check(r); spin(15 * time.Millisecond) })
	t.Logf("com 15 ms artificiais: %v", per)
	if per <= costCeil {
		t.Errorf("custo de %v com 15 ms artificiais ficou abaixo do teto de %v: a medição não pega regressão", per, costCeil)
	}
}
