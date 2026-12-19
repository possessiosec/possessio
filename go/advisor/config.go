// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package advisor

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"strings"

	"possessiosec.com/possessio/go/jsonstrict"
)

// Format é o formato do arquivo de configuração do conselheiro.
const Format = "possessio-advisor/1"

// Funcionalidades (spec/suite/llm-advisor.md §8). Cada uma se liga sozinha.
const (
	FeatRoutes     = "routes"      // F2 rotas caras
	FeatVPatch     = "vpatch"      // F1 patch virtual a partir de ataques
	FeatSummary    = "summary"     // F3 resumo e triagem
	FeatPositive   = "positive"    // F4 revisão do modelo positivo
	FeatFlow       = "flow"        // F5 sinal de caminho e rascunho de contrato
	FeatDeceive    = "deceive"     // F6 conteúdo do engano
	FeatVulns      = "vulns"       // F7 vulnerabilidades, passivo
	FeatLab        = "lab"         // F8 teste ativo, só laboratório
	FeatSelfReview = "self-review" // F9 revisão do próprio Possessio (CI)
)

// Features é a lista fechada, em ordem.
var Features = []string{FeatRoutes, FeatVPatch, FeatSummary, FeatPositive, FeatFlow, FeatDeceive, FeatVulns, FeatLab, FeatSelfReview}

// Níveis de dado (BK-LLM20).
const (
	DataShape    = "shape"
	DataRedacted = "redacted"
	DataRaw      = "raw"
)

// Perfis do provedor (BK-LLM11).
const (
	ProfileLocal    = "local"
	ProfileExternal = "external"
)

// Tetos fixos no código, acima de qualquer configuração (BK-LLM38).
const (
	MaxCallsPerBatch   = 20
	MaxOutputTokens    = 8192
	MaxPromptBytes     = 48 << 10
	MaxTimeoutSeconds  = 300
	MaxResponseBytes   = 1 << 20
	DefaultTimeoutSecs = 60
)

// minData é o nível mínimo que cada funcionalidade precisa para ser útil: patch e teste de laboratório leem o
// conteúdo do ataque (redigido); as outras só formas. O admin pode subir, nunca descer abaixo do que o código usa.
var minData = map[string]string{FeatVPatch: DataRedacted, FeatLab: DataRedacted, FeatSelfReview: DataRedacted}

// FeatureConfig liga e limita uma funcionalidade.
type FeatureConfig struct {
	Enabled       bool
	External      bool    // aceita provedor externo para esta funcionalidade (BK-LLM11)
	Data          string  // shape | redacted | raw
	TokensPerDay  int64   // 0 = sem LLM (só a parte determinística)
	MoneyPerMonth float64 // na moeda de Price; 0 = sem teto de valor (só o de tokens)
	CallsPerBatch int
}

// Price é o preço por milhão de tokens, informado pelo admin (BK-LLM36).
type Price struct {
	Currency      string
	InputPerMTok  float64
	OutputPerMTok float64
}

// Budget é o teto geral em dinheiro, na moeda de Price, somando todas as funcionalidades: por dia, por semana
// (ISO) e por mês. 0 = sem teto naquele período. O primeiro teto atingido para todas as chamadas até virar o período.
type Budget struct {
	MoneyPerDay, MoneyPerWeek, MoneyPerMonth float64
}

// ReasoningEfforts são os níveis de raciocínio aceitos (reasoning_effort do formato compatível com OpenAI); "" não envia o campo.
var ReasoningEfforts = []string{"minimal", "low", "medium", "high", "xhigh"}

// Provider é o endpoint compatível com OpenAI (BK-LLM10).
type Provider struct {
	BaseURL        string
	Model          string
	APIKeyRef      string // secret:<nome> (/run/secrets), vault:, kms:, file: só em laboratório; "" sem chave (servidor local)
	TimeoutSeconds int
	AllowedHosts   []string
	MaxTokensField string // "max_tokens" (padrão) ou "max_completion_tokens"
	// ReasoningEffort vai como reasoning_effort quando não vazio; aí temperature não é enviado (modelos de
	// raciocínio recusam). O raciocínio é cobrado como saída e cabe em MaxOutputTokens.
	ReasoningEffort string
}

// Config é a configuração inteira.
type Config struct {
	Environment     string // production | lab
	Language        string // idioma das explicações (BCP 47), padrão en
	Provider        Provider
	PseudonymKeyRef string // chave de pseudônimo da instalação (BK-LLM22), a mesma da telemetria
	ContentKeyRef   string // chave AES-256 para guardar o conteúdo enviado (BK-LLM23); "" não guarda conteúdo
	StateDir        string
	Price           Price
	Budget          Budget // teto geral do servidor, somando as funcionalidades (BK-LLM43)
	Features        map[string]FeatureConfig
	Profile         string // calculado por Resolve
}

// Lab diz se a instalação está marcada como laboratório.
func (c *Config) Lab() bool { return c.Environment == "lab" }

// ErrConfig é a configuração recusada.
var ErrConfig = errors.New("advisor: configuração inválida")

func cfgErr(what string) error { return fmt.Errorf("%w: %s", ErrConfig, what) }

func exact(m map[string]any, required, optional []string) error {
	allowed := map[string]bool{}
	for _, k := range required {
		allowed[k] = true
		if _, ok := m[k]; !ok {
			return cfgErr("falta " + k)
		}
	}
	for _, k := range optional {
		allowed[k] = true
	}
	for k := range m {
		if !allowed[k] {
			return cfgErr("campo desconhecido " + k)
		}
	}
	return nil
}

func num(v any) (float64, bool) {
	switch x := v.(type) {
	case int64:
		return float64(x), true
	case float64:
		return x, true
	}
	return 0, false
}

// ParseConfig lê a configuração com o parser estrito. Não resolve rede nem segredos (ver Resolve).
func ParseConfig(raw []byte) (*Config, error) {
	m, err := jsonstrict.ParseObject(string(raw))
	if err != nil {
		return nil, cfgErr("JSON")
	}
	if err := exact(m, []string{"format", "environment", "provider", "pseudonym_key_ref", "state_dir", "features"},
		[]string{"language", "content_key_ref", "price", "budget"}); err != nil {
		return nil, err
	}
	if m["format"] != Format {
		return nil, cfgErr("format")
	}
	c := &Config{Language: "en", Features: map[string]FeatureConfig{}}
	c.Environment, _ = m["environment"].(string)
	if c.Environment != "production" && c.Environment != "lab" {
		return nil, cfgErr("environment")
	}
	if l, ok := m["language"]; ok {
		if c.Language, _ = l.(string); c.Language == "" || len(c.Language) > 16 {
			return nil, cfgErr("language")
		}
	}
	c.PseudonymKeyRef, _ = m["pseudonym_key_ref"].(string)
	if err := CheckRef(c.PseudonymKeyRef, c.Lab()); err != nil {
		return nil, cfgErr("pseudonym_key_ref")
	}
	if v, ok := m["content_key_ref"]; ok {
		c.ContentKeyRef, _ = v.(string)
		if err := CheckRef(c.ContentKeyRef, c.Lab()); err != nil {
			return nil, cfgErr("content_key_ref")
		}
	}
	c.StateDir, _ = m["state_dir"].(string)
	if c.StateDir == "" || !strings.HasPrefix(c.StateDir, "/") || strings.Contains(c.StateDir, "..") {
		return nil, cfgErr("state_dir")
	}
	if err := parseProvider(m["provider"], c); err != nil {
		return nil, err
	}
	if b, ok := m["budget"]; ok {
		bm, ok := b.(map[string]any)
		if !ok {
			return nil, cfgErr("budget")
		}
		if err := exact(bm, nil, []string{"money_per_day", "money_per_week", "money_per_month"}); err != nil {
			return nil, err
		}
		for k, dst := range map[string]*float64{"money_per_day": &c.Budget.MoneyPerDay, "money_per_week": &c.Budget.MoneyPerWeek, "money_per_month": &c.Budget.MoneyPerMonth} {
			if v, has := bm[k]; has {
				n, okn := num(v)
				if !okn || n < 0 || n > 1e9 {
					return nil, cfgErr("budget." + k)
				}
				*dst = n
			}
		}
	}
	if p, ok := m["price"]; ok {
		pm, ok := p.(map[string]any)
		if !ok {
			return nil, cfgErr("price")
		}
		if err := exact(pm, []string{"currency", "input_per_mtok", "output_per_mtok"}, nil); err != nil {
			return nil, err
		}
		c.Price.Currency, _ = pm["currency"].(string)
		in, ok1 := num(pm["input_per_mtok"])
		out, ok2 := num(pm["output_per_mtok"])
		if len(c.Price.Currency) != 3 || !ok1 || !ok2 || in < 0 || out < 0 {
			return nil, cfgErr("price")
		}
		c.Price.InputPerMTok, c.Price.OutputPerMTok = in, out
	}
	fm, ok := m["features"].(map[string]any)
	if !ok {
		return nil, cfgErr("features")
	}
	known := map[string]bool{}
	for _, f := range Features {
		known[f] = true
	}
	for name, v := range fm {
		if !known[name] {
			return nil, cfgErr("funcionalidade desconhecida " + name)
		}
		fc, err := parseFeature(name, v, c)
		if err != nil {
			return nil, err
		}
		c.Features[name] = fc
	}
	return c, nil
}

func parseProvider(v any, c *Config) error {
	pm, ok := v.(map[string]any)
	if !ok {
		return cfgErr("provider")
	}
	if err := exact(pm, []string{"base_url", "model"}, []string{"api_key_ref", "timeout_seconds", "allowed_hosts", "max_tokens_field", "reasoning_effort"}); err != nil {
		return err
	}
	p := &c.Provider
	p.BaseURL, _ = pm["base_url"].(string)
	u, err := url.Parse(p.BaseURL)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return cfgErr("provider.base_url")
	}
	p.Model, _ = pm["model"].(string)
	// Nome exato, nunca um apelido móvel (BK-LLM12).
	lm := strings.ToLower(p.Model)
	if p.Model == "" || len(p.Model) > 128 || strings.HasSuffix(lm, "latest") || strings.ContainsAny(p.Model, " \t\n") {
		return cfgErr("provider.model")
	}
	if v, ok := pm["api_key_ref"]; ok {
		p.APIKeyRef, _ = v.(string)
		if err := CheckRef(p.APIKeyRef, c.Lab()); err != nil {
			return cfgErr("provider.api_key_ref")
		}
	}
	p.TimeoutSeconds = DefaultTimeoutSecs
	if v, ok := pm["timeout_seconds"]; ok {
		n, ok := v.(int64)
		if !ok || n < 1 || n > MaxTimeoutSeconds {
			return cfgErr("provider.timeout_seconds")
		}
		p.TimeoutSeconds = int(n)
	}
	if v, ok := pm["allowed_hosts"]; ok {
		a, ok := v.([]any)
		if !ok || len(a) > 8 {
			return cfgErr("provider.allowed_hosts")
		}
		for _, x := range a {
			h, ok := x.(string)
			if !ok || h == "" || strings.ContainsAny(h, "/:@ ") {
				return cfgErr("provider.allowed_hosts")
			}
			p.AllowedHosts = append(p.AllowedHosts, strings.ToLower(h))
		}
	}
	p.MaxTokensField = "max_tokens"
	if v, ok := pm["max_tokens_field"]; ok {
		p.MaxTokensField, _ = v.(string)
		if p.MaxTokensField != "max_tokens" && p.MaxTokensField != "max_completion_tokens" {
			return cfgErr("provider.max_tokens_field")
		}
	}
	if v, ok := pm["reasoning_effort"]; ok {
		p.ReasoningEffort, _ = v.(string)
		valid := false
		for _, e := range ReasoningEfforts {
			valid = valid || e == p.ReasoningEffort
		}
		if !valid {
			return cfgErr("provider.reasoning_effort")
		}
	}
	if u.Scheme == "http" && p.APIKeyRef != "" {
		// Chave de API só vai por TLS; http só serve para servidor local sem chave.
		return cfgErr("provider: chave de API exige https")
	}
	return nil
}

func parseFeature(name string, v any, c *Config) (FeatureConfig, error) {
	fm, ok := v.(map[string]any)
	if !ok {
		return FeatureConfig{}, cfgErr("features." + name)
	}
	if err := exact(fm, []string{"enabled"}, []string{"external", "data", "tokens_per_day", "money_per_month", "calls_per_batch"}); err != nil {
		return FeatureConfig{}, err
	}
	f := FeatureConfig{Data: DataShape, CallsPerBatch: 5}
	if d := minData[name]; d != "" {
		f.Data = d
	}
	f.Enabled, ok = fm["enabled"].(bool)
	if !ok {
		return f, cfgErr("features." + name + ".enabled")
	}
	if x, has := fm["external"]; has {
		if f.External, ok = x.(bool); !ok {
			return f, cfgErr("features." + name + ".external")
		}
	}
	if x, has := fm["data"]; has {
		f.Data, _ = x.(string)
	}
	switch f.Data {
	case DataShape, DataRedacted:
	case DataRaw:
		// Dado cru só em laboratório (BK-LLM20); o perfil local é conferido em Resolve.
		if !c.Lab() {
			return f, cfgErr("features." + name + ".data: raw só em laboratório")
		}
	default:
		return f, cfgErr("features." + name + ".data")
	}
	if minData[name] == DataRedacted && f.Data == DataShape {
		return f, cfgErr("features." + name + ".data: precisa de redacted")
	}
	if x, has := fm["tokens_per_day"]; has {
		if f.TokensPerDay, ok = x.(int64); !ok || f.TokensPerDay < 0 || f.TokensPerDay > 1e9 {
			return f, cfgErr("features." + name + ".tokens_per_day")
		}
	}
	if x, has := fm["money_per_month"]; has {
		var okm bool
		if f.MoneyPerMonth, okm = num(x); !okm || f.MoneyPerMonth < 0 {
			return f, cfgErr("features." + name + ".money_per_month")
		}
	}
	if x, has := fm["calls_per_batch"]; has {
		n, ok := x.(int64)
		if !ok || n < 1 || n > MaxCallsPerBatch {
			return f, cfgErr("features." + name + ".calls_per_batch")
		}
		f.CallsPerBatch = int(n)
	}
	if name == FeatLab && f.Enabled && !c.Lab() {
		return f, cfgErr("features.lab: só em instalação marcada como laboratório")
	}
	return f, nil
}

// Resolver de nomes, trocável no teste.
type Resolver interface {
	LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error)
}

func private(a netip.Addr) bool {
	a = a.Unmap()
	return a.IsLoopback() || a.IsPrivate() || a.IsLinkLocalUnicast()
}

// Resolve calcula o perfil (local quando todo endereço do host é loopback ou de rede privada) e confere a regra do
// perfil externo: o host na lista allowed_hosts e cada funcionalidade ligada com external true (BK-LLM11). Dado
// cru exige perfil local.
func (c *Config) Resolve(ctx context.Context, r Resolver) error {
	u, _ := url.Parse(c.Provider.BaseURL)
	host := strings.ToLower(u.Hostname())
	var addrs []netip.Addr
	if a, err := netip.ParseAddr(host); err == nil {
		addrs = []netip.Addr{a}
	} else {
		if r == nil {
			r = net.DefaultResolver
		}
		got, err := r.LookupNetIP(ctx, "ip", host)
		if err != nil || len(got) == 0 {
			return cfgErr("provider: host não resolve")
		}
		addrs = got
	}
	c.Profile = ProfileLocal
	for _, a := range addrs {
		if !private(a) {
			c.Profile = ProfileExternal
		}
	}
	for name, f := range c.Features {
		if !f.Enabled {
			continue
		}
		if f.Data == DataRaw && c.Profile != ProfileLocal {
			return cfgErr("features." + name + ": raw só com provedor local")
		}
		if c.Profile == ProfileExternal && !f.External {
			return cfgErr("features." + name + ": provedor externo sem external true")
		}
	}
	if c.Profile == ProfileExternal {
		ok := false
		for _, h := range c.Provider.AllowedHosts {
			if h == host {
				ok = true
			}
		}
		if !ok {
			return cfgErr("provider: host externo fora de allowed_hosts")
		}
		if u.Scheme != "https" {
			return cfgErr("provider: externo exige https")
		}
	}
	return nil
}
