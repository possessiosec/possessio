// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package gate

import (
	"bytes"
	"strings"
	"sync"
	"testing"
	"time"

	"possessiosec.com/possessio/go/jsonstrict"
)

func routesJSON(t *testing.T, text string) []any {
	t.Helper()
	m, err := jsonstrict.ParseObject(`{"routes":` + text + `}`)
	if err != nil {
		t.Fatal(err)
	}
	return m["routes"].([]any)
}

// A política nova de um bundle do sync entra no gate em execução, sem reiniciar (BK-R13, control-plane-sync §7).
func TestApplyPolicySwapsRoutesWithoutRestart(t *testing.T) {
	g := behaviorGate(t, monitorRoute, nil, Options{})
	if d := g.Check(plainBearer()); d.Mode != "monitor" || !d.Forward {
		t.Fatalf("antes: %+v", d)
	}
	hash := g.Config().Hash
	if err := g.ApplyPolicy(routesJSON(t, `[{"id":"accounts","match":"/v1/accounts/**","require":"dpop"}]`), "bundle-7", time.Unix(1_800_000_000, 0)); err != nil {
		t.Fatal(err)
	}
	d := g.Check(plainBearer())
	if d.Mode != "enforce" || d.Forward || d.Reason != "proof.MISSING" || d.RouteID != "accounts" {
		t.Fatalf("depois: %+v", d)
	}
	if g.Config().Hash == hash || !strings.Contains(g.Config().Hash, "bundle-7") {
		t.Fatalf("hash da configuração não mudou: %s", g.Config().Hash)
	}
}

func TestApplyPolicyRefusedKeepsCurrent(t *testing.T) {
	g := behaviorGate(t, monitorRoute, nil, Options{})
	bad := []string{
		`[{"id":"a","match":"/x/**"},{"id":"b","match":"/X/**"}]`,   // ambígua
		`[{"id":"a","match":"/x/**","require":"dbsc"}]`,             // módulo ausente
		`[{"id":"a","match":"/x/**","mode":"monitor","owner":"t"}]`, // monitor sem prazo
		`[{"id":"default","match":"/x/**"}]`,                        // id reservado
	}
	for _, b := range bad {
		if err := g.ApplyPolicy(routesJSON(t, b), "x", time.Unix(1_800_000_000, 0)); err == nil {
			t.Fatalf("aceitou %s", b)
		}
	}
	if d := g.Check(plainBearer()); d.Mode != "monitor" || d.RouteID != "accounts" {
		t.Fatalf("política mudou depois de recusa: %+v", d)
	}
}

// Depois do prazo do último bundle válido, rotas em enforce recusam com 503; monitor segue (BK-R13).
func TestPolicyStaleFailsClosedOnEnforce(t *testing.T) {
	g := behaviorGate(t, `[{"id":"accounts","match":"/v1/accounts/**","require":"dpop"},`+strings.TrimPrefix(strings.Replace(monitorRoute, `"accounts","match":"/v1/accounts/**"`, `"cards","match":"/v1/cards/**"`, 1), "["), nil, Options{})
	g.SetPolicyStale(true)
	d := g.Check(plainBearer())
	if d.Status != 503 || d.Reason != "unavailable.POLICY_STALE" || d.Forward {
		t.Fatalf("enforce com política vencida: %+v", d)
	}
	req := plainBearer()
	req.RawPath = "/v1/cards"
	if d := g.Check(req); d.Mode != "monitor" || !d.Forward {
		t.Fatalf("monitor com política vencida: %+v", d)
	}
	g.SetPolicyStale(false)
	if d := g.Check(plainBearer()); d.Reason != "proof.MISSING" {
		t.Fatalf("depois de bundle novo: %+v", d)
	}
}

func TestApplyPolicyIsRaceFree(t *testing.T) {
	g := behaviorGate(t, monitorRoute, nil, Options{})
	routes := routesJSON(t, `[{"id":"accounts","match":"/v1/accounts/**","require":"dpop"}]`)
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for k := 0; k < 200; k++ {
				g.Check(plainBearer())
			}
		}()
	}
	for k := 0; k < 50; k++ {
		_ = g.ApplyPolicy(routes, "v", time.Unix(1_800_000_000, 0))
		g.SetPolicyStale(k%2 == 0)
	}
	wg.Wait()
}

// Eventos do sync (BK-R15) entram na mesma cadeia do log de decisão que vai para o SIEM.
func TestEventsShareTheDecisionChain(t *testing.T) {
	var buf bytes.Buffer
	l := NewJSONDecisionLog(&buf, 16, "genesis")
	at := time.Unix(1_800_000_000, 0)
	l.Record(DecisionRecord{At: at, RID: "r1", Route: "pix", Mode: "enforce", Decision: "allow", Status: 200})
	l.Event(Event{At: at, Kind: "cpsync.applied", Fields: map[string]string{"version": "7", "signers": "control:abc", "diff": "routes ~pix"}})
	l.Close()
	ls := lines(&buf)
	if len(ls) != 2 || VerifyChain("genesis", ls) != 0 {
		t.Fatalf("cadeia: %q", buf.String())
	}
	if !strings.Contains(ls[1], `"event":"cpsync.applied"`) || !strings.Contains(ls[1], `"version":"7"`) || !strings.Contains(ls[1], `"seq":2`) {
		t.Fatalf("evento: %s", ls[1])
	}
}

// Um bundle que traz o app de outro host no mesmo caminho: a escolha por host usa as origens das rotas novas. Com as
// origens do arquivo (uma só), o host novo caía na escolha só por caminho e podia levar a rota em monitor do outro
// app, sem prova; com as origens do bundle, leva a própria rota (dpop, enforce).
func TestApplyPolicyRecomputesOrigins(t *testing.T) {
	g := behaviorGate(t, monitorRoute, nil, Options{})
	bundle := strings.TrimSuffix(monitorRoute, "]") + `,{"id":"b-accounts","match":"/v1/accounts/**","origin":"https://b.example.com","require":"dpop"}]`
	if err := g.ApplyPolicy(routesJSON(t, bundle), "bundle-8", time.Unix(1_800_000_000, 0)); err != nil {
		t.Fatal(err)
	}
	req := plainBearer()
	req.Authority = "b.example.com"
	if d := g.Check(req); d.RouteID != "b-accounts" || d.Mode != "enforce" || d.Forward || d.Reason != "proof.MISSING" {
		t.Fatalf("host b com a rota do outro app: %+v", d)
	}
	// e o host que saiu do bundle deixa de ser declarado: cai na escolha das origens que valem agora
	if err := g.ApplyPolicy(routesJSON(t, `[{"id":"b-only","match":"/v1/**","origin":"https://b.example.com","require":"dpop"}]`), "bundle-9", time.Unix(1_800_000_000, 0)); err != nil {
		t.Fatal(err)
	}
	if o := g.Config().origins; len(o) != 1 || !o["https://b.example.com"] {
		t.Fatalf("origens depois do bundle: %v", o)
	}
}
