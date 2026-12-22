// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package gate

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"testing"
	"time"

	"possessiosec.com/possessio/go/bodylimit"
)

// Duas aplicações com limites diferentes, como o apps.sh escreve: files com 256 KiB e thumbs com 8 KiB; accounts sem
// limite declarado (o padrão de 64 KiB e a regra de sempre).
const (
	filesLimit  = 256 << 10
	thumbsLimit = 8 << 10
)

func r4Limits(t *testing.T, mode string) *r4fix {
	t.Helper()
	return r4With(t, mode, false, map[string]map[string]any{
		"files":  {"bodyLimit": filesLimit},
		"thumbs": {"bodyLimit": thumbsLimit},
	}, "thumbs")
}

// BK-UL03, ST-1121: em cada aplicação, o corpo de exatamente o limite passa, e limite+1 é 413 request.BODY_TOO_LARGE
// em todo modo, venha o excesso no corpo que chegou ou só no content-length (a borda cortou). Binário aleatório e
// multipart com arquivo, para o limite maior não virar request.TOO_LARGE_TO_INSPECT (o saldo cresce com o corpo).
func TestRouteBodyLimitBoundaryPerApplication(t *testing.T) {
	for _, mode := range allModes {
		f := r4Limits(t, mode)
		for path, limit := range map[string]int{"/v1/files/up": filesLimit, "/v1/thumbs/up": thumbsLimit} {
			for name, c := range uploadBodies(21, limit) {
				d := f.g.Check(withBody(f.base(mode, "POST", path), c.ct, c.body))
				if !d.Forward || strings.HasPrefix(d.Reason, "request.") {
					t.Errorf("%s, %s, %s, %d bytes (o limite): %s %d %q; tem de passar", mode, path, name, limit, d.Kind, d.Status, d.Reason)
				}
			}
			for name, c := range uploadBodies(22, limit+1) {
				d := f.g.Check(withBody(f.base(mode, "POST", path), c.ct, c.body))
				if d.Forward || d.Status != 413 || d.Reason != "request.BODY_TOO_LARGE" {
					t.Errorf("%s, %s, %s, %d bytes: %s %d %q; limite+1 é 413 request.BODY_TOO_LARGE", mode, path, name, limit+1, d.Kind, d.Status, d.Reason)
				}
				// A borda cortou no limite e o content-length diz limite+1.
				r := withBody(f.base(mode, "POST", path), c.ct, c.body[:limit])
				r.Headers["content-length"] = []string{strconv.Itoa(limit + 1)}
				r.BodySeen = false
				if d := f.g.Check(r); d.Forward || d.Status != 413 || d.Reason != "request.BODY_TOO_LARGE" {
					t.Errorf("%s, %s, %s, cortado com content-length %d: %s %d %q", mode, path, name, limit+1, d.Kind, d.Status, d.Reason)
				}
			}
		}
	}
}

// O limite de uma aplicação não vale para a outra: o corpo de 64 KiB passa em files e é 413 em thumbs; o de 64 KiB+1
// passa em files. A rota sem limite declarado segue como antes (nenhum request.BODY_TOO_LARGE).
func TestRouteBodyLimitIsPerApplication(t *testing.T) {
	f := r4Limits(t, "enforce")
	body := randomBytes(5, bodylimit.Default+1)
	if d := f.g.Check(withBody(f.own("POST", "/v1/files/up"), "image/png", body)); !d.Forward {
		t.Errorf("files, 64 KiB+1: %s %d %q", d.Kind, d.Status, d.Reason)
	}
	if d := f.g.Check(withBody(f.own("POST", "/v1/thumbs/up"), "image/png", body[:bodylimit.Default])); d.Status != 413 || d.Reason != "request.BODY_TOO_LARGE" {
		t.Errorf("thumbs, 64 KiB: %s %d %q", d.Kind, d.Status, d.Reason)
	}
	for _, mode := range allModes {
		f := r4Limits(t, mode)
		r := withBody(f.base(mode, "POST", "/v1/accounts/up"), "image/png", body)
		if d := f.g.Check(r); d.Reason == "request.BODY_TOO_LARGE" {
			t.Errorf("%s, rota sem limite declarado: %q; a regra dela não mudou", mode, d.Reason)
		}
	}
	for path, want := range map[string]int{"/v1/files/x": filesLimit, "/v1/thumbs/x": thumbsLimit, "/v1/accounts/x": bodylimit.Default, "/nada": bodylimit.Default} {
		if got := f.g.BodyLimit("api.example.com", path, "POST"); got != want {
			t.Errorf("BodyLimit(%s) = %d, want %d", path, got, want)
		}
	}
}

// BK-UL04, ST-1122: o saldo da inspeção cresce com o corpo que chegou, nunca com o limite. O mesmo pior caso de
// budgetWorstCases (feito para estourar o saldo) segue recusado na rota de 256 KiB, e o trabalho gasto por byte
// recebido nunca passa do que um corpo de 64 KiB pode gastar hoje.
func TestRouteBodyLimitDoesNotOpenACostAttack(t *testing.T) {
	f := r4Limits(t, "enforce")
	for name, r := range budgetWorstCases() {
		if len(r.Body) > filesLimit {
			continue
		}
		r.RawPath = "/v1/files/up"
		start := time.Now()
		d := f.g.Check(r)
		took := time.Since(start)
		if d.Forward || d.Reason != "request.TOO_LARGE_TO_INSPECT" && d.Reason != "request.BODY_TOO_LARGE" {
			t.Errorf("%s: %s %q; o pior caso tem de ser recusado", name, d.Kind, d.Reason)
		}
		t.Logf("%s: %d bytes de corpo, %q, %v", name, len(r.Body), d.Reason, took)
	}
	// No teto (1 MiB), o mesmo pior caso repetido até encher o corpo: recusado, e o trabalho fica no saldo de 4x.
	big := r4With(t, "enforce", false, map[string]map[string]any{"big": {"bodyLimit": bodylimit.Max}}, "big")
	for name, r := range budgetWorstCases() {
		if len(r.Body) < 1000 {
			continue
		}
		body := []byte(strings.Repeat(string(r.Body)+" ", bodylimit.Max/(len(r.Body)+1)))
		r = withBody(big.own("POST", "/v1/big/up"), "text/plain", body)
		w := newWorkBudgetFor(len(body))
		st := strayTokensIn(r.RawPath, r.Headers, w)
		bd, _ := strayBodyIn(r.Body, r.Headers, w)
		if spent := st.work + bd.work; spent > w.totalWork()+maxScan {
			t.Errorf("%s em 1 MiB: %d de trabalho, saldo %d", name, spent, w.totalWork())
		}
		start := time.Now()
		d := big.g.Check(r)
		took := time.Since(start)
		// O teto de texto cresce com o saldo: o pior caso que cabe nele é lido inteiro e passa (não há token), o que não
		// cabe é recusado. Nunca passa sem inspeção: o mesmo corpo com um token escondido em base64 aninhado no fim é
		// recusado, achado o token ou estourado o saldo.
		if d.Reason != "request.TOO_LARGE_TO_INSPECT" && (d.Reason != "" || !d.Forward) {
			t.Errorf("%s em 1 MiB: %s %q", name, d.Kind, d.Reason)
		}
		hidden := " " + base64.StdEncoding.EncodeToString([]byte(base64.StdEncoding.EncodeToString([]byte(big.tok("victim", nil)))))
		r = withBody(big.own("POST", "/v1/big/up"), "text/plain", append(body[:min(len(body), bodylimit.Max-len(hidden))], hidden...))
		if h := big.g.Check(r); h.Forward {
			t.Errorf("%s em 1 MiB com token no fim: %s %q; o token tem de ser achado", name, h.Kind, h.Reason)
		} else {
			t.Logf("%s em 1 MiB com token no fim: %q", name, h.Reason)
		}
		t.Logf("%s em 1 MiB: %d bytes, %q, %v", name, len(body), d.Reason, took)
	}
	perByte := float64(maxRequestWork) / float64(bodylimit.Default)
	for _, n := range []int{bodylimit.Default, filesLimit, filesLimit + 1, 512 << 10, bodylimit.Max} {
		w := newWorkBudgetFor(n)
		if got := float64(w.totalWork()) / float64(max(n, bodylimit.Default)); got > perByte {
			t.Errorf("%d bytes: saldo de %d, %g por byte, acima de %g", n, w.totalWork(), got, perByte)
		}
		if w.totalWork() != maxRequestWork*bodylimit.Budget(n) || w.totalSteps() != maxRequestSteps*bodylimit.Budget(n) {
			t.Errorf("%d bytes: saldo %d/%d", n, w.totalWork(), w.totalSteps())
		}
	}
	// O saldo é o do corpo que chegou, não o do limite: corpo pequeno na rota grande tem o saldo de sempre.
	if w := newWorkBudgetFor(min(100, filesLimit)); w.totalWork() != maxRequestWork {
		t.Errorf("corpo de 100 bytes na rota de 256 KiB: saldo %d", w.totalWork())
	}
}

// BK-UL02: bodyLimit fora de 1024..1048576, ou que não é inteiro, recusa a carga com config.ROUTE_BODY_LIMIT.
func TestRouteBodyLimitConfigRange(t *testing.T) {
	mk := func(v any) string {
		raw, _ := json.Marshal(map[string]any{
			"gate": map[string]any{"issuer": "https://gate.example.com"}, "defaultOrigin": chOrigin,
			"token":  map[string]any{"issuer": "https://idp.example.com", "audience": "api", "jwksUri": "https://idp.example.com/jwks"},
			"routes": []any{map[string]any{"id": "files", "match": "/v1/files/**", "backend": "files", "require": "dpop", "bodyLimit": v}},
		})
		return string(raw)
	}
	now := time.Date(2027, 1, 20, 12, 0, 0, 0, time.UTC)
	for _, v := range []any{bodylimit.Min, bodylimit.Default, filesLimit, bodylimit.Max} {
		cfg, err := ParseConfig(mk(v), now, nil)
		if err != nil {
			t.Errorf("bodyLimit %v: %v", v, err)
			continue
		}
		if got := cfg.Routes[0].Limit(); got != v {
			t.Errorf("bodyLimit %v: Limit() = %d", v, got)
		}
	}
	for _, v := range []any{0, -1, bodylimit.Min - 1, bodylimit.Max + 1, 1.5, "65536", true} {
		_, err := ParseConfig(mk(v), now, nil)
		var ce *ConfigError
		if err == nil || !errors.As(err, &ce) || ce.Code != "config.ROUTE_BODY_LIMIT" {
			t.Errorf("bodyLimit %v: %v; esperava config.ROUTE_BODY_LIMIT", v, err)
		}
	}
}

// BK-UL03: o excesso só no corpo que chegou, sem content-length (chunked), também é 413.
func TestRouteBodyLimitWithoutContentLength(t *testing.T) {
	for _, mode := range allModes {
		f := r4Limits(t, mode)
		r := withBody(f.base(mode, "POST", "/v1/thumbs/up"), "application/octet-stream", bytes.Repeat([]byte{0xff}, thumbsLimit+1))
		delete(r.Headers, "content-length")
		if d := f.g.Check(r); d.Forward || d.Status != 413 || d.Reason != "request.BODY_TOO_LARGE" {
			t.Errorf("%s: %d bytes sem content-length: %s %d %q", mode, thumbsLimit+1, d.Kind, d.Status, d.Reason)
		}
	}
}

// BK-UL04: na rota de 1 MiB, o upload de exatamente 1 MiB passa em todo modo: o saldo e o teto de texto do corpo
// crescem com os bytes que chegaram. Com o saldo de sempre (768 KiB de trabalho, 256 KiB de texto) ele seria
// request.TOO_LARGE_TO_INSPECT.
func TestRouteBodyLimitAtTheCeilingPasses(t *testing.T) {
	for _, mode := range allModes {
		f := r4With(t, mode, false, map[string]map[string]any{"files": {"bodyLimit": bodylimit.Max}})
		for name, c := range uploadBodies(23, bodylimit.Max) {
			d := f.g.Check(withBody(f.base(mode, "POST", "/v1/files/up"), c.ct, c.body))
			if !d.Forward || strings.HasPrefix(d.Reason, "request.") {
				t.Errorf("%s, %s, %d bytes no teto: %s %d %q; tem de passar", mode, name, bodylimit.Max, d.Kind, d.Status, d.Reason)
			}
		}
	}
}

// A fila das buscas caras conta o saldo do pedido, não o de sempre: um pedido com saldo 4x que já gastou mais que
// slowSteps precisa da vaga, e sem vaga é unavailable.BUSY.
func TestScaledBudgetStillQueuesExpensiveSearches(t *testing.T) {
	w := newWorkBudgetFor(1 << 20)
	w.slow = make(chan struct{}, 1)
	w.slow <- struct{}{}
	w.steps = w.totalSteps() - slowSteps/2
	if !w.enter() || w.busy {
		t.Fatal("busca barata pediu vaga")
	}
	w.steps = w.totalSteps() - slowSteps - 1
	if w.enter() || !w.busy {
		t.Fatal("busca cara com saldo 4x passou sem vaga")
	}
}

// Na rota sem limite declarado o teto de texto do corpo segue maxScan: um corpo visto inteiro de maxScan+1 bytes é
// request.TOO_LARGE_TO_INSPECT, nunca lido além do teto de sempre.
func TestUndeclaredRouteKeepsTheTextCeiling(t *testing.T) {
	for _, mode := range allModes {
		f := r4Limits(t, mode)
		for _, n := range []int{maxScan, maxScan + 1} {
			r := withBody(bare("POST", "/v1/accounts/up"), "application/octet-stream", randomBytes(31, n))
			d := f.g.Check(r)
			if (d.Reason == "request.TOO_LARGE_TO_INSPECT") != (n > maxScan) {
				t.Errorf("%s, %d bytes na rota sem limite: %s %q", mode, n, d.Kind, d.Reason)
			}
		}
	}
}
