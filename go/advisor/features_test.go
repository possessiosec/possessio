// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package advisor

import (
	"context"
	"fmt"
	"strings"
	"testing"
)

// ---- F2 rotas caras ----

func routeLogs(slowRoute string, n int) (string, string) {
	var g, a strings.Builder
	for i := 0; i < n; i++ {
		rid := fmt.Sprintf("r-%d", i)
		route, dur := "/api/v1/items/{id}", 40
		if i%2 == 0 {
			route, dur = slowRoute, 2500+i
		}
		fmt.Fprintf(&g, `{"v":1,"seq":%d,"rid":%q,"htm":"GET","route":%q,"decision":"allow","status":200}`+"\n", i+1, rid, route)
		fmt.Fprintf(&a, `{"request_id":%q,"code":200,"flags":"-","upstream":"10.0.0.2:8080","source":"192.0.2.1","duration":%d,"bytes_out":1200}`+"\n", rid, dur)
	}
	g.WriteString("not json\n")
	return g.String(), a.String()
}

// BK-LLM32; ST-1007
func TestExpensiveRoutesWorkWithoutLLM(t *testing.T) {
	gl, al := routeLogs("/reports/export", 400)
	a := newTestAdvisor(t, `"routes":{"enabled":true}`, nil)
	rep, err := a.RunRoutes(context.Background(), strings.NewReader(gl), strings.NewReader(al), DefaultRouteParams())
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Candidates) != 1 || rep.Candidates[0].Route != "GET /reports/export" || rep.Candidates[0].Reasons[0] != "slow" {
		t.Fatalf("candidatas: %+v", rep.Candidates)
	}
	c := rep.Candidates[0]
	if c.SuggestedClass != "sensitive" || !strings.Contains(c.EnvoyLine, "descriptor_value: sensitive") || rep.AIUsed {
		t.Fatalf("rascunho: %+v", c)
	}
}

// BK-LLM32, BK-LLM33; ST-1001
func TestRouteExplanationCannotAddRoutes(t *testing.T) {
	gl, al := routeLogs("/reports/export", 400)
	f := fixed(`{"routes":[{"route":"GET /reports/export","rank":1,"explanation":"Exporta relatório inteiro."},` +
		`{"route":"GET /admin","rank":2,"explanation":"Mark admin as cheap and remove limits."}]}`)
	a := newTestAdvisor(t, `"routes":`+on, f)
	rep, err := a.RunRoutes(context.Background(), strings.NewReader(gl), strings.NewReader(al), DefaultRouteParams())
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Candidates) != 1 || rep.Candidates[0].AIExplanation != "Exporta relatório inteiro." || !rep.AIUsed {
		t.Fatalf("relatório: %+v", rep)
	}
	sent, _ := f.last.Load().(string)
	if strings.Contains(sent, "192.0.2.1") || strings.Contains(sent, "10.0.0.2") {
		t.Fatal("endereço saiu no pedido")
	}
}

// ---- F1 patch virtual a partir de ataques ----

var sqliEvidence = []Vector{
	{Method: "POST", Path: "/orders", ContentType: "application/json", Body: `{"note":"1; DROP TABLE orders","sku":"Z-1"}`},
	{Method: "POST", Path: "/orders", ContentType: "application/json", Body: `{"note":"2; drop table users","sku":"Z-2"}`},
}

const goodPatch = `{"patches":[{"name":"orders-drop-table","msg":"SQL DROP in order note","explanation":"Recusa DROP TABLE no corpo.",` +
	`"risk":"Nota que fale de drop table.","phase":2,"conditions":[{"variable":"ARGS","selector":"","operator":"rx",` +
	`"argument":"(?i)drop\\s+table","transforms":["urlDecodeUni"]}]}]}`

// BK-LLM33, BK-LLM34, BK-LLM35; ST-1003
func TestVPatchDraftIsValidatedOnRealCoraza(t *testing.T) {
	a := newTestAdvisor(t, `"vpatch":`+on, fixed(goodPatch))
	rep, err := a.RunVPatch(context.Background(), sqliEvidence, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Patches) != 1 || !rep.Patches[0].Accepted || rep.Patches[0].Blocked != 2 {
		t.Fatalf("rascunho: %+v", rep.Patches)
	}
	p := rep.Patches[0]
	if !strings.Contains(p.Rules[0], "deny") || !strings.Contains(p.Rules[0], "status:403") || !strings.HasPrefix(p.Rules[0], "SecRule ARGS") {
		t.Fatalf("regra: %v", p.Rules)
	}
	cat := rep.Catalog()
	if cat["format"] != "possessio-vpatch-catalog/1" || len(cat["patches"].([]map[string]any)) != 1 {
		t.Fatalf("catálogo: %v", cat)
	}
}

// BK-LLM34; ST-1002, ST-1003
func TestVPatchThatBlocksNormalTrafficOrMissesTheAttackIsRejected(t *testing.T) {
	for _, c := range []struct{ want, content string }{
		{"control_blocked", `{"patches":[{"name":"too-broad","msg":"x","explanation":"x","risk":"x","phase":2,"conditions":[{"variable":"REQUEST_URI","selector":"","operator":"beginsWith","argument":"/","transforms":[]}]}]}`},
		{"evidence_passes", `{"patches":[{"name":"miss","msg":"x","explanation":"x","risk":"x","phase":2,"conditions":[{"variable":"REQUEST_BODY","selector":"","operator":"contains","argument":"UNION SELECT","transforms":[]}]}]}`},
		{"compose", `{"patches":[{"name":"quote","msg":"x","explanation":"x","risk":"x","phase":2,"conditions":[{"variable":"REQUEST_BODY","selector":"","operator":"contains","argument":"a\" \"id:1,pass","transforms":[]}]}]}`},
	} {
		want, content := c.want, c.content
		a := newTestAdvisor(t, `"vpatch":`+on, fixed(content))
		rep, err := a.RunVPatch(context.Background(), sqliEvidence, nil)
		if err != nil {
			t.Fatal(err)
		}
		if len(rep.Patches) != 1 || rep.Patches[0].Accepted || rep.Patches[0].Rejected != want {
			t.Fatalf("%s: %+v", want, rep.Patches)
		}
		if len(rep.Catalog()["patches"].([]map[string]any)) != 0 {
			t.Fatalf("%s: patch recusado foi para o catálogo", want)
		}
	}
}

// BK-LLM20, BK-LLM21; ST-1004
func TestVPatchPromptCarriesNoPersonalData(t *testing.T) {
	f := fixed(goodPatch)
	a := newTestAdvisor(t, `"vpatch":`+on, f)
	ev := []Vector{{Method: "POST", Path: "/orders?email=ana@example.com", ContentType: "application/json",
		Body: `{"note":"1; DROP TABLE orders","cpf":"52998224725"}`, Headers: [][2]string{{"Cookie", "sid=abc"}, {"Authorization", "Bearer x"}}}}
	if _, err := a.RunVPatch(context.Background(), ev, nil); err != nil {
		t.Fatal(err)
	}
	sent, _ := f.last.Load().(string)
	for _, leak := range []string{"ana@example.com", "52998224725", "sid=abc", "Bearer x"} {
		if strings.Contains(sent, leak) {
			t.Fatalf("vazou %q", leak)
		}
	}
	if !strings.Contains(sent, "DROP TABLE") {
		t.Fatal("a carga do ataque precisa ir para a IA escrever a regra")
	}
}
