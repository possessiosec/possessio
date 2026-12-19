// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package advisor

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"possessiosec.com/possessio/go/jsonstrict"
)

// BK-LLM41; ST-1005, ST-1013: secret:<nome> lê só do diretório de segredos, recusa nome que sai dele, link,
// permissão aberta e arquivo vazio; o erro nunca traz o valor.
func TestRunSecretsReadsOnlyClosedFiles(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, SecretAPIKey), []byte("sk-test-0123456789abcdef\n"), 0o400); err != nil {
		t.Fatal(err)
	}
	// "open" tem de ficar legível por grupo e outros (0644) para provar a recusa; o modo vem do atual
	if err := os.WriteFile(filepath.Join(dir, "open"), []byte("sk-open-0123456789"), 0o600); err != nil {
		t.Fatal(err)
	}
	if fi, err := os.Stat(filepath.Join(dir, "open")); err != nil || os.Chmod(filepath.Join(dir, "open"), fi.Mode().Perm()|0o044) != nil {
		t.Fatalf("afrouxar open: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "empty"), []byte("\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	outside := filepath.Join(t.TempDir(), "x")
	if err := os.WriteFile(outside, []byte("sk-outside-0123456789"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(dir, "link")); err != nil {
		t.Fatal(err)
	}
	s := RunSecrets{Dir: dir}
	b, err := s.Resolve("secret:" + SecretAPIKey)
	if err != nil || strings.TrimSpace(string(b)) != "sk-test-0123456789abcdef" {
		t.Fatalf("%q %v", b, err)
	}
	for _, ref := range []string{"secret:open", "secret:empty", "secret:link", "secret:../x", "secret:A", "secret:", "file:/etc/passwd", "secret:missing"} {
		if b, err := s.Resolve(ref); err == nil {
			t.Fatalf("%s aceito: %q", ref, b)
		} else if strings.Contains(err.Error(), "sk-") {
			t.Fatalf("%s: erro com o valor: %v", ref, err)
		}
	}
	for ref, ok := range map[string]bool{"secret:advisor-api-key": true, "secret:../x": false, "secret:a/b": false, "vault:kv/x#y": true, "file:/x": false} {
		if (CheckRef(ref, false) == nil) != ok {
			t.Fatalf("CheckRef(%s) != %v", ref, ok)
		}
	}
}

func form(t *testing.T, body string) Form {
	t.Helper()
	root, err := jsonstrict.ParseObject(body)
	if err != nil {
		t.Fatal(err)
	}
	f, err := ParseForm(root)
	if err != nil {
		t.Fatal(err)
	}
	return f
}

// BK-LLM42; ST-1004, ST-1013: o formulário da console monta um advisor.json que o próprio ParseConfig aceita;
// OpenAI vira provedor externo com host listado, HTTPS, external em cada funcionalidade e a chave só por
// referência. Campo "key" é recusado: a chave não passa pela console.
func TestFormRendersOpenAIConfigWithoutTheKey(t *testing.T) {
	f := form(t, `{"preset":"openai","model":"gpt-5-mini-2025-08-07","language":"pt-BR","currency":"usd","input_per_mtok":0.25,"output_per_mtok":2,
	 "features":{"routes":{"enabled":true,"tokens_per_day":100000,"money_per_month":20},"vpatch":{"enabled":true,"tokens_per_day":50000}}}`)
	out, warn, err := f.Render()
	if err != nil {
		t.Fatal(err)
	}
	c, err := ParseConfig(out)
	if err != nil {
		t.Fatal(err)
	}
	if c.Provider.BaseURL != OpenAIBaseURL || c.Provider.APIKeyRef != "secret:"+SecretAPIKey || c.Provider.MaxTokensField != "max_completion_tokens" ||
		len(c.Provider.AllowedHosts) != 1 || c.Provider.AllowedHosts[0] != "api.openai.com" || c.PseudonymKeyRef != "secret:"+SecretPseudonym {
		t.Fatalf("%+v", c.Provider)
	}
	if !c.Features[FeatRoutes].External || c.Features[FeatVPatch].Data != DataRedacted || c.Price.Currency != "USD" {
		t.Fatalf("%+v", c.Features)
	}
	for _, w := range []string{"external_data", "external_redacted", "no_money_cap", "key_needed"} {
		if !strings.Contains(strings.Join(warn, ","), w) {
			t.Fatalf("sem aviso %s: %v", w, warn)
		}
	}
	if strings.Contains(string(out), "sk-") {
		t.Fatal("chave no arquivo")
	}
	root, _ := jsonstrict.ParseObject(`{"preset":"openai","model":"m","key":"sk-abc"}`)
	if _, err := ParseForm(root); err == nil {
		t.Fatal("campo key aceito")
	}
}

// BK-LLM42: servidor local sem chave; patch sem redigir sobe para redigido; laboratório e revisão do próprio
// código não entram pela console; outro serviço exige HTTPS e não aceita endereço local.
func TestFormLocalAndRefusals(t *testing.T) {
	f := form(t, `{"preset":"local","base_url":"http://127.0.0.1:11434/v1","model":"qwen3-14b-q4","features":{"vpatch":{"enabled":true,"data":"shape","tokens_per_day":1000},"routes":{"enabled":true}}}`)
	out, warn, err := f.Render()
	if err != nil {
		t.Fatal(err)
	}
	c, _ := ParseConfig(out)
	if c.Provider.APIKeyRef != "" || c.Features[FeatVPatch].Data != DataRedacted || c.Features[FeatRoutes].External {
		t.Fatalf("%s", out)
	}
	if strings.Contains(strings.Join(warn, ","), "key_needed") || strings.Contains(strings.Join(warn, ","), "external_data") {
		t.Fatalf("%v", warn)
	}
	for _, body := range []string{
		`{"preset":"local","base_url":"http://127.0.0.1:1/v1","model":"m","features":{"lab":{"enabled":true}}}`,
		`{"preset":"local","base_url":"http://127.0.0.1:1/v1","model":"m","features":{"self-review":{"enabled":true}}}`,
		`{"preset":"magic","model":"m"}`,
		`{"preset":"openai","model":"m","features":{"routes":{"enabled":true,"data":"raw"}}}`,
	} {
		root, err := jsonstrict.ParseObject(body)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := ParseForm(root); err == nil {
			t.Fatalf("aceito: %s", body)
		}
	}
	for _, body := range []string{
		`{"preset":"other","base_url":"http://llm.example.com/v1","model":"m"}`,
		`{"preset":"other","base_url":"https://10.0.0.5/v1","model":"m"}`,
		`{"preset":"local","base_url":"http://127.0.0.1:1/v1","model":"m-latest"}`,
		`{"preset":"local","base_url":"http://127.0.0.1:1/v1","model":"m","uses_key":true}`,
	} {
		if _, _, err := form(t, body).Render(); err == nil {
			t.Fatalf("aceito: %s", body)
		}
	}
}

// BK-LLM43; ST-1006: o teto geral do servidor (dia, semana, mês) soma todas as funcionalidades e para as chamadas
// no primeiro teto; o motivo fica no evento. O nível de raciocínio vai como reasoning_effort, sem temperature.
func TestServerCeilingAndReasoningEffort(t *testing.T) {
	f := form(t, `{"preset":"openai","model":"gpt-6-luna","reasoning_effort":"xhigh","input_per_mtok":0.1,"output_per_mtok":0.5,
	 "money_per_day":0.002,"money_per_week":5,"money_per_month":10,
	 "features":{"routes":{"enabled":true,"tokens_per_day":1000000},"summary":{"enabled":true,"tokens_per_day":1000000}}}`)
	out, warn, err := f.Render()
	if err != nil {
		t.Fatal(err)
	}
	c, err := ParseConfig(out)
	if err != nil {
		t.Fatal(err)
	}
	if c.Provider.ReasoningEffort != "xhigh" || c.Budget.MoneyPerDay != 0.002 || c.Budget.MoneyPerMonth != 10 {
		t.Fatalf("%+v %+v", c.Provider, c.Budget)
	}
	if strings.Contains(strings.Join(warn, ","), "no_money_cap") {
		t.Fatalf("%v", warn)
	}
	if _, err := ParseConfig([]byte(strings.Replace(string(out), `"xhigh"`, `"turbo"`, 1))); err == nil {
		t.Fatal("reasoning_effort desconhecido aceito")
	}
	if _, _, err := form(t, `{"preset":"openai","model":"m","money_per_day":1,"features":{"routes":{"enabled":true,"money_per_month":1}}}`).Render(); err != nil {
		t.Fatal(err)
	} else if _, w, _ := form(t, `{"preset":"openai","model":"m","money_per_day":1}`).Render(); !strings.Contains(strings.Join(w, ","), "price_needed") {
		t.Fatalf("sem aviso de preço: %v", w)
	}
}

// BK-LLM43; ST-1006: com o teto geral do dia já perto do fim, a próxima chamada é recusada antes de sair e o evento
// diz server_ceiling; reasoning_effort substitui temperature no pedido.
func TestServerCeilingStopsAskBeforeSending(t *testing.T) {
	f := fixed(`{"routes":[]}`)
	a := newTestAdvisor(t, `"routes":{"enabled":true,"tokens_per_day":1000000}`, f)
	a.Cfg.Price = Price{Currency: "USD", InputPerMTok: 1, OutputPerMTok: 1}
	a.Cfg.Budget = Budget{MoneyPerDay: 0.0001}
	if _, err := a.Ask(context.Background(), FeatRoutes, "t", map[string]any{"x": 1}, routesSchema, 500); !errors.Is(err, ErrBudget) {
		t.Fatalf("passou do teto geral: %v", err)
	}
	if f.calls.Load() != 0 {
		t.Fatal("saiu acima do teto geral")
	}
	ev, _ := os.ReadFile(filepath.Join(a.Cfg.StateDir, "events.jsonl"))
	if !strings.Contains(string(ev), `"reason":"server_ceiling"`) {
		t.Fatalf("%s", ev)
	}
	a.Cfg.Budget = Budget{MoneyPerDay: 1, MoneyPerWeek: 1, MoneyPerMonth: 1}
	if _, err := a.Ask(context.Background(), FeatRoutes, "t", map[string]any{"x": 2}, routesSchema, 500); err != nil {
		t.Fatal(err)
	}
	if d, w, m := a.Totals(); d <= 0 || d != w || w != m {
		t.Fatalf("totais %v %v %v", d, w, m)
	}

	var got atomic.Value
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		got.Store(string(b))
		_, _ = w.Write([]byte(`{"choices":[{"finish_reason":"stop","message":{"content":"{\"ok\":\"y\"}"}}],"usage":{"prompt_tokens":1,"completion_tokens":1}}`))
	}))
	defer srv.Close()
	c := NewClient(Provider{BaseURL: srv.URL + "/v1", Model: "m", TimeoutSeconds: 5, MaxTokensField: "max_completion_tokens", ReasoningEffort: "xhigh"}, "")
	if _, err := c.Complete(context.Background(), "t", "s", "u", Obj(map[string]*Schema{"ok": Str(8, "")}), 100); err != nil {
		t.Fatal(err)
	}
	body := got.Load().(string)
	if !strings.Contains(body, `"reasoning_effort":"xhigh"`) || strings.Contains(body, "temperature") || !strings.Contains(body, `"max_completion_tokens":100`) {
		t.Fatalf("%s", body)
	}
}
