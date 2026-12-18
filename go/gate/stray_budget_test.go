// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package gate

import (
	"encoding/base64"
	"fmt"
	"strings"
	"testing"
	"time"
)

// budgetWorstCases são pedidos sem credencial montados para gastar o saldo: começos de JWT (busca quadrática, paga
// do saldo) e base64 aninhado (a camada mais cara por byte), no cabeçalho e no corpo, até o teto do recebido.
func budgetWorstCases() map[string]*CheckRequest {
	quad := strings.Repeat("ey", 2900) + ".x.y"
	var hb, bb, nb strings.Builder
	for i := 0; hb.Len() < 250_000; i++ {
		fmt.Fprintf(&hb, "%s%d.x.y ", strings.Repeat("ey", 2900), i)
	}
	for i := 0; bb.Len() < 250_000; i++ {
		fmt.Fprintf(&bb, "%s%d.y.z ", strings.Repeat("ew", 2900), i)
	}
	for i := 0; nb.Len() < 250_000; i++ {
		v := fmt.Sprintf(`{"k%d":"%s"}`, i, strings.Repeat("v", 400))
		for range 4 {
			v = base64.StdEncoding.EncodeToString([]byte(v))
		}
		nb.WriteString(v + " ")
	}
	mk := func(header, body string) *CheckRequest {
		r := withBody(bare("POST", "/v1/files/up"), "text/plain", []byte(body))
		r.Headers["x-a"] = []string{header}
		return r
	}
	// base64 de texto com "+", "%2B" e "-" a cada 60 letras: quatro leituras por camada e um "+" de UTF-7 por pedaço. Antes
	// de os passos contarem, 63 KB assim gastavam 238 ms de CPU sem acabar com o saldo de bytes.
	var mb strings.Builder
	mixed := base64.StdEncoding.EncodeToString([]byte(strings.Repeat(`{"a":"v~>%2B+-_\u002b ey.x"}`, 1400)))
	for i := 0; i < len(mixed); i += 60 {
		mb.WriteString(mixed[i:min(i+60, len(mixed))] + "+%2B-")
	}
	return map[string]*CheckRequest{
		"sinais de mais":           mk("a", mb.String()[:min(mb.Len(), 63_000)]),
		"começos de JWT":           mk(quad, quad),
		"começos de JWT, cheio":    mk(hb.String(), bb.String()),
		"base64 aninhado, cheio":   mk(nb.String()[:200_000], nb.String()),
		"aninhado no cabeçalho só": mk(nb.String()[:250_000], "x"),
	}
}

// decodedWork é o trabalho que caminho, cabeçalhos e corpo tiraram do saldo do pedido (recebido e
// decodificado), varridos como o Check varre.
func decodedWork(r *CheckRequest) (work int, reason string) {
	w := newWorkBudget()
	st := strayTokensIn(r.RawPath, r.Headers, w)
	bd, _ := strayBodyIn(r.Body, r.Headers, w)
	reason = st.reason
	if reason == "" {
		reason = bd.reason
	}
	return st.work + bd.work, reason
}

// O saldo é do pedido, não de cada scanner: o pior caso montado gasta no máximo o saldo (mais a última cobrança, que
// é o que descobre o estouro), somando cabeçalhos e corpo, e vira recusa por orçamento no Check, falha fechada.
func TestRequestBudgetIsSharedAcrossHeadersAndBody(t *testing.T) {
	f := r4(t, "enforce", false)
	for name, r := range budgetWorstCases() {
		w, why := decodedWork(r)
		t.Logf("%s: %d bytes do saldo de %d", name, w, maxRequestWork)
		if w > maxRequestWork+maxScan {
			t.Errorf("%s: o pedido gastou %d bytes de trabalho, além do saldo de %d", name, w, maxRequestWork)
		}
		if why != "request.TOO_LARGE_TO_INSPECT" {
			t.Errorf("%s: o saldo não estourou (%q): a forma não mede o pior caso", name, why)
		}
		if d := f.g.Check(r); d.Kind != "deny" || d.Reason != "request.TOO_LARGE_TO_INSPECT" {
			t.Errorf("%s: %s %q; estourar o saldo é recusa, não passagem sem inspeção", name, d.Kind, d.Reason)
		}
	}
}

// Nenhum pedido legítimo do corpus cai no orçamento: os corpos de 62 a 256 KB de costBodies, cada um com cabeçalhos
// comuns de navegador e um cookie de sessão de 4 KB, passam pela varredura inteira e chegam à decisão de credencial.
func TestRequestBudgetLeavesLegitimateRequestsAlone(t *testing.T) {
	f := r4(t, "enforce", false)
	cookie := "sess=" + base64.RawURLEncoding.EncodeToString([]byte(strings.Repeat(`{"cart":[1,2,3],"theme":"dark"}`, 96)))
	most := 0
	for name, b := range costBodies() {
		ct := "application/json"
		if strings.HasPrefix(b, "a=") {
			ct = "application/x-www-form-urlencoded"
		}
		r := withBody(bare("POST", "/v1/files/up"), ct, []byte(b))
		r.Headers["cookie"] = []string{cookie}
		r.Headers["user-agent"] = []string{"Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36"}
		r.Headers["accept-language"] = []string{"pt-BR,pt;q=0.9,en;q=0.8"}
		w, why := decodedWork(r)
		most = max(most, w)
		t.Logf("%s: %d bytes do saldo (%.0f%%)", name, w, 100*float64(w)/float64(maxRequestWork))
		if why == "request.TOO_LARGE_TO_INSPECT" {
			t.Errorf("%s: pedido legítimo recusado pelo orçamento (%d bytes)", name, w)
		}
		if d := f.g.Check(r); d.Reason == "request.TOO_LARGE_TO_INSPECT" {
			t.Errorf("%s: Check recusou pelo orçamento", name)
		}
	}
	t.Logf("maior legítimo: %d bytes; saldo %d (folga %.1fx)", most, maxRequestWork, float64(maxRequestWork)/float64(most))
	for name, b := range costBodies() {
		sc := newScanner(newWorkBudget())
		if sc.text(b, 0); 3*sc.steps > 2*maxRequestSteps {
			t.Errorf("%s: %d passos de %d: folga menor que 1,5x", name, sc.steps, maxRequestSteps)
		}
	}
	if 3*most > 2*maxRequestWork {
		t.Errorf("o maior pedido legítimo usa %d de %d bytes do saldo: folga menor que 1,5x", most, maxRequestWork)
	}
}

// unbounded é um saldo sem limite, para medir o custo que o saldo do pedido corta.
func unbounded() *workBudget { return &workBudget{left: 1 << 40, steps: 1 << 40} }

// O saldo de passos deixa os pedidos legítimos em paz: o maior do corpus usa no máximo 2/3 de maxRequestSteps
// (folga de 1,5x, a mesma do saldo de bytes), medido sem saldo, caminho, cabeçalhos e corpo juntos como no Check.
func TestRequestStepsLeaveLegitimateRequestsAlone(t *testing.T) {
	most, which := 0, ""
	for _, c := range diffCorpus() {
		if !strings.HasPrefix(c.name, "legítimo:") {
			continue
		}
		w := unbounded()
		steps := strayTokensIn(c.req.RawPath, c.req.Headers, w).steps
		if len(c.req.Body) > 0 {
			bd, _ := strayBodyIn(c.req.Body, c.req.Headers, w)
			steps += bd.steps
		}
		t.Logf("%s: %d passos (%.0f%% do saldo)", c.name, steps, 100*float64(steps)/maxRequestSteps)
		if steps > most {
			most, which = steps, c.name
		}
	}
	if most == 0 {
		t.Fatal("nenhum pedido legítimo no corpus")
	}
	t.Logf("maior legítimo: %s, %d passos; saldo %d (folga %.2fx)", which, most, maxRequestSteps, float64(maxRequestSteps)/float64(most))
	if 3*most > 2*maxRequestSteps {
		t.Errorf("%s usa %d de %d passos do saldo: folga menor que 1,5x", which, most, maxRequestSteps)
	}
}

// ST-1095, BK-L7-15: o saldo de passos segura a CPU: nenhuma forma, nem a que gasta poucos bytes, passa dele por mais que as passagens de um
// único texto (a conta fecha no começo de cada um).
func TestRequestStepsAreBounded(t *testing.T) {
	for name, r := range budgetWorstCases() {
		w := newWorkBudget()
		steps := strayTokensIn(r.RawPath, r.Headers, w).steps
		bd, _ := strayBodyIn(r.Body, r.Headers, w)
		if steps += bd.steps; steps > maxRequestSteps+16*maxScan {
			t.Errorf("%s: %d passos, saldo de %d", name, steps, maxRequestSteps)
		}
	}
}

// BenchmarkStrayWorstRequests: CPU da varredura dos pedidos montados para gastar o saldo.
func BenchmarkStrayWorstRequests(b *testing.B) {
	for name, r := range budgetWorstCases() {
		b.Run(name, func(b *testing.B) {
			for b.Loop() {
				decodedWork(r)
			}
		})
	}
}

// ST-1095, BK-L7-16: a busca cara espera vaga; a comum não passa pela fila. Sem vaga a tempo é 503 em todo modo, e a vaga sempre volta.
func TestExpensiveSearchWaitsApart(t *testing.T) {
	costly := budgetWorstCases()["sinais de mais"]
	for _, mode := range allModes {
		f := r4(t, mode, false)
		for range cap(f.g.slow) {
			f.g.slow <- struct{}{}
		}
		if d := f.g.Check(costly); d.Forward || d.Status != 503 || d.Reason != "unavailable.BUSY" {
			t.Errorf("%s: sem vaga: %+v", mode, d)
		}
		start := time.Now()
		if d := f.g.Check(f.own("GET", freshPath())); !d.Forward || time.Since(start) >= slowWait {
			t.Errorf("%s: o pedido comum esperou a fila das caras: %v %+v", mode, time.Since(start), d)
		}
		for range cap(f.g.slow) {
			<-f.g.slow
		}
		if d := f.g.Check(costly); d.Reason != "request.TOO_LARGE_TO_INSPECT" || len(f.g.slow) != 0 {
			t.Errorf("%s: com vaga: %s, %d vagas presas", mode, d.Reason, len(f.g.slow))
		}
	}
}

// Nenhum pedido pequeno é caro: cabeçalhos comuns, cookie de 4 KB e corpo de 8 KB não chegam perto da fila.
func TestCommonRequestsNeverQueue(t *testing.T) {
	for name, b := range costBodies() {
		r := withBody(bare("POST", "/v1/files/up"), "application/json", []byte(b[:8<<10]))
		r.Headers["cookie"] = []string{"sess=" + base64.RawURLEncoding.EncodeToString([]byte(strings.Repeat(`{"cart":[1,2,3],"theme":"dark"}`, 96)))}
		w := newWorkBudget()
		strayTokensIn(r.RawPath, r.Headers, w)
		strayBodyIn(r.Body, r.Headers, w)
		if used := maxRequestSteps - w.steps; used > slowSteps {
			t.Errorf("%s: %d passos, a fila começa em %d", name, used, slowSteps)
		}
	}
}

// loose recusa, antes de somar ao tamanho do buffer, um texto maior que o saldo do pedido (CodeQL
// go/allocation-size-overflow): a conta de text já o teria recusado, e a guarda vale para quem chamar loose direto.
func TestLooseRefusesTextOverRequestWork(t *testing.T) {
	sc := newScanner(unbounded())
	sc.loose(strings.Repeat("QUJD", maxRequestWork/4+1), 1)
	if !sc.tooLarge {
		t.Fatal("texto acima de maxRequestWork lido por loose sem recusa")
	}
	ok := newScanner(unbounded())
	if ok.loose(strings.Repeat("QUJD", 16), 1); ok.tooLarge {
		t.Fatal("texto curto recusado por loose")
	}
}
