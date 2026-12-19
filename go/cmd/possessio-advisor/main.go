// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

// possessio-advisor é o conselheiro de LLM opcional da suíte (spec/suite/llm-advisor.md, S-0067). Roda no plano de
// controle, em lote, fora do caminho do pedido: lê logs e rascunhos que a suíte já escreve e grava rascunhos para
// uma pessoa revisar e assinar nos fluxos que já existem. Nenhum componente que decide sobre um pedido o chama.
// Sem LLM configurado, as partes determinísticas (rotas caras, alertas do modelo, prazos, plano do laboratório)
// continuam funcionando.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"sort"
	"strings"
	"syscall"

	"possessiosec.com/possessio/go/advisor"
	"possessiosec.com/possessio/go/deceive/zone"
	"possessiosec.com/possessio/go/telemetry/secretref"
	"possessiosec.com/possessio/go/waf/vpatch"
)

const usage = `uso: possessio-advisor <comando> -config arquivo [opções]
comandos:
  check            confere a configuração e mostra o perfil (local ou externo)
  status           uso do orçamento por funcionalidade
  routes           rotas caras a partir do log do gate e do access log (F2)
  vpatch           patch virtual a partir da evidência de ataque (F1)
  summary          resumo e triagem dos eventos (F3)
  positive-review  revisão do rascunho do modelo positivo (F4)
  flow-review      explicação das regras do sinal de caminho (F5)
  contract-draft   rascunho de contrato do guard a partir de OpenAPI (F5)
  deceive-pool     texto do engano gerado fora de linha (F6)
  vulns            avisos públicos contra o inventário da aplicação (F7)
  lab-plan         plano de teste ativo, só em laboratório com escopo assinado (F8)
  self-review      revisão de segurança de um diff do próprio Possessio, para a CI (F9)
  eval             conjunto de avaliação contra o modelo configurado`

func die(err error) {
	fmt.Fprintln(os.Stderr, "possessio-advisor:", err)
	os.Exit(1)
}

func inDir(path string) (*os.Root, string, error) {
	p, err := filepath.Abs(path)
	if err != nil {
		return nil, "", err
	}
	r, err := os.OpenRoot(filepath.Dir(p))
	if err != nil {
		return nil, "", err
	}
	return r, filepath.Base(p), nil
}

const maxInput = 256 << 20

func readFile(path string) ([]byte, error) {
	if path == "-" {
		return io.ReadAll(io.LimitReader(os.Stdin, maxInput))
	}
	r, name, err := inDir(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = r.Close() }() // só leitura
	f, err := r.Open(name)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }() // só leitura
	b, err := io.ReadAll(io.LimitReader(f, maxInput+1))
	if err != nil {
		return nil, err
	}
	if len(b) > maxInput {
		return nil, fmt.Errorf("%s: maior que %d bytes", path, maxInput)
	}
	return b, nil
}

func optFile(path string) []byte {
	if path == "" {
		return nil
	}
	b, err := readFile(path)
	if err != nil {
		die(err)
	}
	return b
}

func writeOut(path string, v any) {
	b, err := marshalIndent(v)
	if err != nil {
		die(err)
	}
	writeRaw(path, b)
}

func writeRaw(path string, b []byte) {
	if path == "" || path == "-" {
		_, _ = os.Stdout.Write(b)
		return
	}
	r, name, err := inDir(path)
	if err != nil {
		die(err)
	}
	defer func() { _ = r.Close() }() // o erro da escrita sai de WriteFile
	if err := r.WriteFile(name, b, 0o600); err != nil {
		die(err)
	}
}

// open monta o conselheiro a partir da configuração: segredos por secret:<nome> (/run/secrets, o que o advisor.sh
// grava), por secretref (file: só em laboratório; vault: e
// kms: entram pelo deploy, como na telemetria) e o cliente do provedor só quando alguma funcionalidade usa LLM.
func open(ctx context.Context, path string) *advisor.Advisor {
	raw, err := readFile(path)
	if err != nil {
		die(err)
	}
	cfg, err := advisor.ParseConfig(raw)
	if err != nil {
		die(err)
	}
	if err := cfg.Resolve(ctx, nil); err != nil {
		die(err)
	}
	dir := os.Getenv("POSSESSIO_ADVISOR_SECRETS_DIR")
	if dir == "" {
		dir = advisor.DefaultSecretsDir
	}
	sec := secretref.Mux{"secret": advisor.RunSecrets{Dir: dir}}
	if cfg.Lab() {
		sec["file"] = secretref.Files{}
	}
	pseudo, err := sec.Resolve(cfg.PseudonymKeyRef)
	if err != nil {
		die(err)
	}
	red, err := advisor.NewRedactor(bytes.TrimSpace(pseudo))
	if err != nil {
		die(err)
	}
	var content []byte
	if cfg.ContentKeyRef != "" {
		if content, err = sec.Resolve(cfg.ContentKeyRef); err != nil {
			die(err)
		}
		content = bytes.TrimSpace(content)
	}
	var llm advisor.Completer
	for _, f := range cfg.Features {
		if f.Enabled && f.TokensPerDay > 0 {
			key := ""
			if cfg.Provider.APIKeyRef != "" {
				b, err := sec.Resolve(cfg.Provider.APIKeyRef)
				if err != nil {
					die(err)
				}
				key = strings.TrimSpace(string(b))
			}
			llm = advisor.NewClient(cfg.Provider, key)
			break
		}
	}
	a, err := advisor.New(cfg, llm, red, content)
	if err != nil {
		die(err)
	}
	return a
}

func need(a *advisor.Advisor, feature string) {
	if !a.Enabled(feature) {
		die(fmt.Errorf("funcionalidade %q desligada na configuração", feature))
	}
}

func reader(path string) io.Reader {
	if path == "" {
		return nil
	}
	return bytes.NewReader(optFile(path))
}

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, usage)
		os.Exit(2)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	cmd, args := os.Args[1], os.Args[2:]
	fs := flag.NewFlagSet(cmd, flag.ExitOnError)
	config := fs.String("config", "/etc/possessio/advisor.json", "configuração do conselheiro")
	out := fs.String("out", "-", "arquivo de saída (- é a saída padrão)")
	gateLog := fs.String("gate-log", "", "log de decisão do gate")
	accessLog := fs.String("access-log", "", "access log JSON do Envoy")
	wafLog := fs.String("waf-log", "", "log do possessio-waf")
	findings := fs.String("findings", "", "achados possessio-pentest/1 do engano")
	controls := fs.String("controls", "", "pedidos de controle possessio-advisor-controls/1")
	catalog := fs.String("catalog", "", "onde gravar os patches aceitos no formato do catálogo")
	model := fs.String("model", "", "arquivo do modelo (positivo ou de caminho)")
	openapi := fs.String("openapi", "", "descrição OpenAPI 3 em JSON")
	app := fs.String("app", "", "nome da aplicação no contrato")
	release := fs.String("release", "", "release da aplicação no contrato")
	langs := fs.String("langs", "en", "idiomas do texto do engano (como POSSESSIO_DECEIVE_LANGS)")
	inventory := fs.String("inventory", "", "inventário possessio-advisor-inventory/1")
	osv := fs.String("osv", "", "avisos OSV em JSON")
	kev := fs.String("kev", "", "catálogo CISA KEV em JSON")
	scope := fs.String("scope", "", "escopo assinado possessio-advisor-scope/1")
	keys := fs.String("keys", "", "chaves públicas de operador {\"keys\":{...}}")
	zapOut := fs.String("zap-out", "", "onde gravar o YAML do framework de automação do ZAP")
	diff := fs.String("diff", "", "diff unificado (- para a entrada padrão)")
	govuln := fs.String("govulncheck", "", "saída JSON do govulncheck")
	md := fs.String("md", "", "onde gravar o relatório em Markdown")
	floor := fs.Float64("floor", 0.6, "taxa mínima de rascunhos úteis na avaliação")
	minReq := fs.Int("min-requests", advisor.DefaultRouteParams().MinRequests, "pedidos mínimos por rota")
	slow := fs.Float64("slow-ms", advisor.DefaultRouteParams().SlowP95Ms, "p95 de duração para chamar de lenta")
	if err := fs.Parse(args); err != nil {
		die(err)
	}
	if cmd == "help" || cmd == "-h" || cmd == "--help" {
		fmt.Println(usage)
		return
	}
	a := open(ctx, *config)
	switch cmd {
	case "check":
		fmt.Printf("perfil: %s\nmodelo: %s\nambiente: %s\n", a.Cfg.Profile, a.Cfg.Provider.Model, a.Cfg.Environment)
		if b := a.Cfg.Budget; b.MoneyPerDay+b.MoneyPerWeek+b.MoneyPerMonth > 0 {
			fmt.Printf("teto geral (%s): dia %.2f semana %.2f mês %.2f (0 = sem teto)\n", a.Cfg.Price.Currency, b.MoneyPerDay, b.MoneyPerWeek, b.MoneyPerMonth)
		}
		names := make([]string, 0, len(a.Cfg.Features))
		for n := range a.Cfg.Features {
			names = append(names, n)
		}
		sort.Strings(names)
		for _, n := range names {
			f := a.Cfg.Features[n]
			llm := "sem LLM"
			if f.TokensPerDay > 0 {
				llm = fmt.Sprintf("LLM até %d tokens/dia", f.TokensPerDay)
			}
			fmt.Printf("%-16s ligada=%v dado=%s %s\n", n, f.Enabled, f.Data, llm)
		}
	case "status":
		tok, money := a.Usage()
		d, w, m := a.Totals()
		b := a.Cfg.Budget
		writeOut(*out, map[string]any{"model": a.Cfg.Provider.Model, "tokens_today": tok, "money_this_month": money, "currency": a.Cfg.Price.Currency,
			"server_spent":   map[string]any{"day": d, "week": w, "month": m},
			"server_ceiling": map[string]any{"day": b.MoneyPerDay, "week": b.MoneyPerWeek, "month": b.MoneyPerMonth}})
	case "routes":
		need(a, advisor.FeatRoutes)
		p := advisor.DefaultRouteParams()
		p.MinRequests, p.SlowP95Ms = *minReq, *slow
		rep, err := a.RunRoutes(ctx, reader(*gateLog), reader(*accessLog), p)
		if err != nil {
			die(err)
		}
		writeOut(*out, rep)
	case "vpatch":
		need(a, advisor.FeatVPatch)
		ev, err := advisor.ParsePentest(optFile(*findings))
		if err != nil {
			die(err)
		}
		var ctrl []advisor.Vector
		if *controls != "" {
			if ctrl, err = advisor.ParseControls(optFile(*controls)); err != nil {
				die(err)
			}
		}
		rep, err := a.RunVPatch(ctx, ev, ctrl)
		if err != nil {
			die(err)
		}
		writeOut(*out, rep)
		if *catalog != "" {
			writeOut(*catalog, rep.Catalog())
		}
	case "summary":
		need(a, advisor.FeatSummary)
		rep, err := a.RunSummary(ctx, reader(*wafLog), reader(*gateLog))
		if err != nil {
			die(err)
		}
		writeOut(*out, rep)
	case "positive-review":
		need(a, advisor.FeatPositive)
		rep, err := a.RunPositiveReview(ctx, optFile(*model))
		if err != nil {
			die(err)
		}
		writeOut(*out, rep)
	case "flow-review":
		need(a, advisor.FeatFlow)
		rep, err := a.RunFlowReview(ctx, optFile(*model))
		if err != nil {
			die(err)
		}
		writeOut(*out, rep)
	case "contract-draft":
		need(a, advisor.FeatFlow)
		rep, err := a.RunContractDraft(ctx, optFile(*openapi), *app, *release)
		if err != nil {
			die(err)
		}
		writeOut(*out, rep)
	case "deceive-pool":
		need(a, advisor.FeatDeceive)
		pool, dropped, err := a.GeneratePool(ctx, zone.ParseLangs(*langs))
		if err != nil {
			die(err)
		}
		fmt.Fprintf(os.Stderr, "textos descartados pela regra de conteúdo: %d\n", dropped)
		writeOut(*out, pool)
	case "vulns":
		need(a, advisor.FeatVulns)
		inv, err := advisor.ParseInventory(optFile(*inventory))
		if err != nil {
			die(err)
		}
		adv, err := advisor.ParseOSV(optFile(*osv))
		if err != nil {
			die(err)
		}
		kv := map[string]bool{}
		if *kev != "" {
			if kv, err = advisor.ParseKEV(optFile(*kev)); err != nil {
				die(err)
			}
		}
		var ctrl []advisor.Vector
		if *controls != "" {
			if ctrl, err = advisor.ParseControls(optFile(*controls)); err != nil {
				die(err)
			}
		}
		rep, err := a.RunVulns(ctx, inv, adv, kv, routesOf(*gateLog), ctrl)
		if err != nil {
			die(err)
		}
		writeOut(*out, rep)
	case "lab-plan":
		need(a, advisor.FeatLab)
		ks, err := vpatch.ParseKeys(optFile(*keys))
		if err != nil {
			die(err)
		}
		plan, err := a.RunLabPlan(ctx, optFile(*scope), ks, routesOf(*gateLog))
		if err != nil {
			die(err)
		}
		writeOut(*out, plan)
		if *zapOut != "" {
			writeRaw(*zapOut, []byte(plan.ZAPPlan))
		}
	case "self-review":
		need(a, advisor.FeatSelfReview)
		rep, err := a.RunSelfReview(ctx, string(optFile(*diff)), string(optFile(*govuln)))
		if err != nil {
			die(err)
		}
		writeOut(*out, rep)
		if *md != "" {
			writeRaw(*md, []byte(rep.Markdown()))
		}
	case "eval":
		need(a, advisor.FeatVPatch)
		res, err := a.RunEval(ctx, *floor)
		if err != nil {
			die(err)
		}
		writeOut(*out, res)
		if !res.Passed {
			die(errors.New("o modelo não passou na avaliação"))
		}
	default:
		fmt.Fprintln(os.Stderr, usage)
		os.Exit(2)
	}
}

// routesOf tira as rotas declaradas do log do gate (método e rota, identificadores apagados).
func routesOf(path string) []string {
	if path == "" {
		return nil
	}
	g, err := advisor.ReadGateRoutes(bytes.NewReader(optFile(path)))
	if err != nil {
		die(err)
	}
	return advisor.RouteKeys(g)
}

func marshalIndent(v any) ([]byte, error) {
	var b bytes.Buffer
	e := json.NewEncoder(&b)
	e.SetEscapeHTML(false)
	e.SetIndent("", "  ")
	if err := e.Encode(v); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}
