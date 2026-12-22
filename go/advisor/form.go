// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package advisor

import (
	"errors"
	"net/netip"
	"net/url"
	"sort"
	"strings"
)

// Formulário da console (BK-LLM42): o operador escolhe o provedor, o modelo, o orçamento e quais funcionalidades
// ligar; a console monta aqui o advisor.json e o confere com o mesmo ParseConfig que o comando usa. A chave da API
// nunca faz parte do formulário: o arquivo só aponta para secret:advisor-api-key, que o admin grava no servidor
// (deploy/container/advisor.sh key). Laboratório e revisão do próprio código ficam fora da console de produção.

// Presets de provedor.
const (
	PresetOpenAI = "openai" // api.openai.com, com chave
	PresetLocal  = "local"  // servidor na própria rede (Ollama, vLLM, LM Studio, llama.cpp)
	PresetOther  = "other"  // outro serviço compatível com OpenAI, por HTTPS e com chave
)

// OpenAIBaseURL é o endereço da API da OpenAI.
const OpenAIBaseURL = "https://api.openai.com/v1"

// ConsoleFeatures são as funcionalidades que a console de produção liga.
var ConsoleFeatures = []string{FeatRoutes, FeatSummary, FeatVPatch, FeatPositive, FeatFlow, FeatDeceive, FeatVulns}

// DefaultOpenAIModel é o modelo que os assistentes sugerem.
const DefaultOpenAIModel = "gpt-6-luna"

// DefaultOpenAIForm é a escolha dos assistentes quando o admin só informa a chave da OpenAI (BK-LLM44): rotas caras e
// resumo, só formas (nenhum valor), 100 mil tokens por dia cada e teto do servidor de US$ 10 por mês, com os preços
// publicados do modelo. Patches virtuais, que mandam trechos redigidos, ficam para a tela da conselheira. O
// deploy/container/advisor-openai.json é a saída disto em pt-BR; um teste confere os dois.
func DefaultOpenAIForm(language string) Form {
	return Form{Preset: PresetOpenAI, Model: DefaultOpenAIModel, Language: language, Currency: "USD",
		InPerMTok: 0.10, OutPerMTok: 0.50, MonthCap: 10,
		Features: map[string]FormFeature{
			FeatRoutes:  {Enabled: true, Data: DataShape, TokensPerDay: 100000},
			FeatSummary: {Enabled: true, Data: DataShape, TokensPerDay: 100000},
		}}
}

// FormFeature é a escolha de uma funcionalidade.
type FormFeature struct {
	Enabled       bool
	Data          string
	TokensPerDay  int64
	MoneyPerMonth float64
}

// Form é o formulário inteiro, já lido de JSON estrito.
type Form struct {
	Preset     string
	BaseURL    string
	Model      string
	UsesKey    bool // só para o preset local; openai e other sempre usam chave
	Language   string
	Currency   string
	InPerMTok  float64
	OutPerMTok float64
	Effort     string // reasoning_effort; "" = o padrão do modelo (OpenAI: low)
	DayCap     float64
	WeekCap    float64
	MonthCap   float64
	Features   map[string]FormFeature
}

var errForm = errors.New("advisor: formulário inválido")

func formErr(what string) error { return errors.Join(errForm, errors.New(what)) }

// ParseForm lê o corpo do formulário (objeto de go/jsonstrict). Campo desconhecido, inclusive "key", é recusado:
// a chave não passa pela console.
func ParseForm(root map[string]any) (Form, error) {
	f := Form{Features: map[string]FormFeature{}}
	for k, v := range root {
		switch k {
		case "preset", "base_url", "model", "language", "currency", "reasoning_effort":
			s, ok := v.(string)
			if !ok || len(s) > 256 {
				return f, formErr(k)
			}
			switch k {
			case "preset":
				f.Preset = s
			case "base_url":
				f.BaseURL = strings.TrimSpace(s)
			case "model":
				f.Model = strings.TrimSpace(s)
			case "language":
				f.Language = s
			case "reasoning_effort":
				f.Effort = s
			default:
				f.Currency = s
			}
		case "uses_key":
			b, ok := v.(bool)
			if !ok {
				return f, formErr(k)
			}
			f.UsesKey = b
		case "input_per_mtok", "output_per_mtok":
			n, ok := num(v)
			if !ok || n < 0 || n > 10000 {
				return f, formErr(k)
			}
			if k == "input_per_mtok" {
				f.InPerMTok = n
			} else {
				f.OutPerMTok = n
			}
		case "money_per_day", "money_per_week", "money_per_month":
			n, ok := num(v)
			if !ok || n < 0 || n > 1e9 {
				return f, formErr(k)
			}
			switch k {
			case "money_per_day":
				f.DayCap = n
			case "money_per_week":
				f.WeekCap = n
			default:
				f.MonthCap = n
			}
		case "features":
			m, ok := v.(map[string]any)
			if !ok {
				return f, formErr(k)
			}
			for name, x := range m {
				ff, err := parseFormFeature(name, x)
				if err != nil {
					return f, err
				}
				f.Features[name] = ff
			}
		default:
			return f, formErr("campo desconhecido " + k)
		}
	}
	switch f.Preset {
	case PresetOpenAI, PresetLocal, PresetOther:
	default:
		return f, formErr("preset")
	}
	return f, nil
}

func parseFormFeature(name string, v any) (FormFeature, error) {
	ok := false
	for _, c := range ConsoleFeatures {
		ok = ok || c == name
	}
	m, isMap := v.(map[string]any)
	if !ok || !isMap {
		return FormFeature{}, formErr("features." + name)
	}
	ff := FormFeature{Data: DataShape}
	if d := minData[name]; d != "" {
		ff.Data = d
	}
	for k, x := range m {
		switch k {
		case "enabled":
			b, isB := x.(bool)
			if !isB {
				return ff, formErr("features." + name + ".enabled")
			}
			ff.Enabled = b
		case "data":
			s, isS := x.(string)
			if !isS || (s != DataShape && s != DataRedacted) {
				return ff, formErr("features." + name + ".data")
			}
			ff.Data = s
		case "tokens_per_day":
			n, isN := x.(int64)
			if !isN || n < 0 || n > 1e9 {
				return ff, formErr("features." + name + ".tokens_per_day")
			}
			ff.TokensPerDay = n
		case "money_per_month":
			n, isN := num(x)
			if !isN || n < 0 || n > 1e6 {
				return ff, formErr("features." + name + ".money_per_month")
			}
			ff.MoneyPerMonth = n
		default:
			return ff, formErr("features." + name + "." + k)
		}
	}
	if minData[name] == DataRedacted && ff.Data == DataShape {
		ff.Data = DataRedacted // o patch precisa ler o trecho redigido do ataque
	}
	return ff, nil
}

// localHost diz se o host é obviamente da própria rede: localhost ou IP literal privado ou de loopback. Nome que
// precisa de DNS fica para a conferência no servidor (advisor.sh apply roda o check, que resolve).
func localHost(h string) bool {
	if h == "localhost" {
		return true
	}
	a, err := netip.ParseAddr(h)
	return err == nil && private(a)
}

// Render monta o advisor.json do formulário, confere com ParseConfig e devolve avisos para a tela. Nunca contém a
// chave: só a referência secret:advisor-api-key.
func (f Form) Render() ([]byte, []string, error) {
	base, model := f.BaseURL, f.Model
	external, key := false, f.UsesKey
	maxField := "max_tokens"
	switch f.Preset {
	case PresetOpenAI:
		base, external, key, maxField = OpenAIBaseURL, true, true, "max_completion_tokens"
	case PresetOther:
		external, key = true, true
	}
	u, err := url.Parse(base)
	if err != nil || u.Host == "" || (u.Scheme != "https" && u.Scheme != "http") {
		return nil, nil, formErr("base_url")
	}
	host := strings.ToLower(u.Hostname())
	if f.Preset == PresetLocal && !localHost(host) {
		// nome DNS: o check no servidor decide; aqui só lembramos que precisa resolver para rede privada
		external = false
	}
	if f.Preset == PresetOther && localHost(host) {
		return nil, nil, formErr("base_url: endereço local, use o preset local")
	}
	if key && u.Scheme != "https" {
		return nil, nil, formErr("base_url: chave de API só vai por https")
	}
	prov := map[string]any{"base_url": base, "model": model, "timeout_seconds": int64(DefaultTimeoutSecs), "max_tokens_field": maxField}
	effort := f.Effort
	if effort == "" && f.Preset == PresetOpenAI {
		effort = "low" // os modelos de raciocínio da OpenAI recusam temperature; low é o mais barato que serve
	}
	if effort != "" {
		prov["reasoning_effort"] = effort
	}
	if key {
		prov["api_key_ref"] = "secret:" + SecretAPIKey
	}
	if external {
		prov["allowed_hosts"] = []string{host}
	} else {
		prov["allowed_hosts"] = []string{}
	}
	lang := f.Language
	if lang == "" {
		lang = "en"
	}
	cur := strings.ToUpper(strings.TrimSpace(f.Currency))
	if cur == "" {
		cur = "USD"
	}
	feats := map[string]any{}
	var warnings []string
	anyLLM, redactedOut, noCap := false, false, false
	names := make([]string, 0, len(f.Features))
	for n := range f.Features {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		ff := f.Features[n]
		fm := map[string]any{"enabled": ff.Enabled, "data": ff.Data, "tokens_per_day": ff.TokensPerDay}
		if external {
			fm["external"] = true
		}
		if ff.MoneyPerMonth > 0 {
			fm["money_per_month"] = ff.MoneyPerMonth
		}
		feats[n] = fm
		if ff.Enabled && ff.TokensPerDay > 0 {
			anyLLM = true
			redactedOut = redactedOut || (external && ff.Data == DataRedacted)
			noCap = noCap || (external && ff.MoneyPerMonth == 0)
		}
	}
	cfg := map[string]any{
		"format":            "possessio-advisor/1",
		"environment":       "production",
		"language":          lang,
		"provider":          prov,
		"pseudonym_key_ref": "secret:" + SecretPseudonym,
		"state_dir":         "/var/lib/possessio/advisor",
		"price":             map[string]any{"currency": cur, "input_per_mtok": f.InPerMTok, "output_per_mtok": f.OutPerMTok},
		"features":          feats,
	}
	if f.DayCap > 0 || f.WeekCap > 0 || f.MonthCap > 0 {
		cfg["budget"] = map[string]any{"money_per_day": f.DayCap, "money_per_week": f.WeekCap, "money_per_month": f.MonthCap}
	}
	out, err := marshalIndent(cfg)
	if err != nil {
		return nil, nil, err
	}
	if _, err := ParseConfig(out); err != nil {
		return nil, nil, err
	}
	switch {
	case !anyLLM:
		warnings = append(warnings, "no_llm") // só a parte que não usa IA (estatística de rotas, sinais do aprendizado)
	case external:
		warnings = append(warnings, "external_data") // formas das requisições vão ao provedor
	}
	if redactedOut {
		warnings = append(warnings, "external_redacted") // trechos redigidos de ataques vão ao provedor
	}
	serverCap := f.DayCap > 0 || f.WeekCap > 0 || f.MonthCap > 0
	if noCap && !serverCap {
		warnings = append(warnings, "no_money_cap")
	}
	featCap := false
	for _, ff := range f.Features {
		featCap = featCap || ff.MoneyPerMonth > 0
	}
	if (serverCap || featCap) && f.InPerMTok == 0 && f.OutPerMTok == 0 {
		warnings = append(warnings, "price_needed") // sem preço por token, o gasto em dinheiro fica sempre em zero
	}
	if key {
		warnings = append(warnings, "key_needed")
	}
	if f.Preset == PresetLocal && !localHost(host) {
		warnings = append(warnings, "local_dns") // o check no servidor recusa se o nome não for da rede privada
	}
	return append(out, '\n'), warnings, nil
}
