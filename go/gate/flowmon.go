// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package gate

import (
	"crypto/sha256"
	"encoding/hex"
	"log"
	"net/url"
	"sort"
	"strings"
	"time"

	"possessiosec.com/possessio/go/flow"
)

// FlowConfig é o bloco "flow" de possessio-gate.json: o sinal de caminho aprendido (S-0030). Só existem os
// modos off e monitor; em monitor o sinal é registrado e nunca muda a decisão (BK-F30, BK-F40).
type FlowConfig struct {
	Mode           string // off (padrão) ou monitor
	Model          string // arquivo do modelo aprovado
	SessionCookie  string // cookie de sessão da aplicação; só o hash dele é guardado
	Window         time.Duration
	OriginFallback bool
	MaxKeys        int
	Approvers      string // arquivo PEM com as chaves públicas de quem aprova o modelo; vazio = aprovação não conferida
	MinApprovers   int    // assinaturas de pessoas distintas exigidas (padrão 1)
}

// parseFlow lê o bloco "flow". Bloco ausente é off; qualquer erro recusa a configuração inteira (BK-X6).
func parseFlow(root map[string]any) (FlowConfig, error) {
	c := FlowConfig{Mode: "off", Window: 30 * time.Minute, OriginFallback: true, MaxKeys: 100_000, MinApprovers: 1}
	v, has := root["flow"]
	if !has {
		return c, nil
	}
	f, ok := v.(map[string]any)
	if !ok {
		return c, cerr("FLOW", "flow precisa ser objeto")
	}
	r := &reader{}
	if m := r.str(f, "mode", false); m != "" {
		c.Mode = m
	}
	c.Model, c.SessionCookie = r.str(f, "model", false), r.str(f, "sessionCookie", false)
	if n, ok := r.num(f, "windowSeconds"); ok {
		c.Window = time.Duration(n) * time.Second
	}
	if n, ok := r.num(f, "maxKeys"); ok {
		c.MaxKeys = int(n)
	}
	c.Approvers = r.str(f, "approvers", false)
	if n, ok := r.num(f, "minApprovers"); ok {
		c.MinApprovers = int(n)
	}
	if b, has := f["originFallback"]; has {
		if c.OriginFallback, ok = b.(bool); !ok {
			return c, cerr("FLOW", "originFallback precisa ser booleano")
		}
	}
	switch {
	case r.err != nil:
		return c, r.err
	case c.Mode != "off" && c.Mode != "monitor": // enforce só existe quando as respostas graduadas existirem
		return c, cerr("FLOW_MODE", "flow.mode aceita off ou monitor")
	case c.Mode == "monitor" && c.Model == "":
		return c, cerr("FLOW_MODEL", "flow em monitor exige o arquivo do modelo")
	case c.Window < time.Minute || c.Window > 24*time.Hour:
		return c, cerr("FLOW", "flow.windowSeconds entre 60 e 86400")
	case c.MaxKeys < 1000 || c.MaxKeys > 10_000_000:
		return c, cerr("FLOW", "flow.maxKeys entre 1000 e 10000000")
	case c.MinApprovers < 1 || c.MinApprovers > 5:
		return c, cerr("FLOW", "flow.minApprovers entre 1 e 5")
	}
	return c, nil
}

// FlowModelInfo diz qual modelo o gate carregou: o resumo dos bytes, o modelo aprovado antes dele e quem assinou.
type FlowModelInfo struct {
	Digest, Previous string
	Signers          []string
}

// LoadFlowModel lê o modelo do sinal de caminho e, quando flow.approvers está configurado, exige ao lado dele
// o arquivo <modelo>.approval com as assinaturas de pessoas distintas pedidas em flow.minApprovers, sobre
// exatamente estes bytes (BK-F36). Sem flow.approvers o modelo sobe sem conferência, como antes, e o resumo
// dele vai para o log de partida. read lê um caminho absoluto e limpo.
func LoadFlowModel(c *FlowConfig, read func(string) ([]byte, error)) (*flow.Model, FlowModelInfo, error) {
	text, err := read(c.Model)
	if err != nil {
		return nil, FlowModelInfo{}, err
	}
	m, err := flow.ParseModel(string(text))
	if err != nil {
		return nil, FlowModelInfo{}, err
	}
	info := FlowModelInfo{Digest: flow.Digest(text)}
	if c.Approvers == "" {
		return &m, info, nil
	}
	keys, err := read(c.Approvers)
	if err != nil {
		return nil, info, err
	}
	trusted, err := flow.ParseApprovers(keys)
	if err != nil {
		return nil, info, err
	}
	at, err := read(c.Model + ".approval")
	if err != nil {
		return nil, info, flow.ErrApproval
	}
	a, err := flow.ParseApproval(string(at))
	if err != nil {
		return nil, info, err
	}
	if info.Signers, err = a.Verify(text, trusted, c.MinApprovers); err != nil {
		return nil, info, err
	}
	info.Previous = a.Previous
	return &m, info, nil
}

// FlowSignal é o sinal de caminho anexado à decisão. Nível e motivo vão para o log de decisão (BK-X31); o
// passo fica só na Decision, porque o log nunca leva caminho (BK-S4). Nunca altera Forward nem Status, e não
// vai para o veredito do adaptador: em monitor a borda não tem o que fazer com ele.
type FlowSignal struct {
	Level, Reason, Step string
}

// newFlowScorer monta o avaliador a partir do modelo aprovado. Sem modelo, ou fora de monitor, não há sinal.
func newFlowScorer(c *FlowConfig, m *flow.Model) *flow.Scorer {
	if c.Mode != "monitor" || m == nil {
		return nil
	}
	return flow.NewScorer(*m, c.Window, c.OriginFallback, c.MaxKeys, 3)
}

// observeFlow avalia um pedido que o gate decidiu encaminhar ao backend, na passagem final: depois do núcleo,
// do desafio anti-robô e das extensões. Pedido recusado, desafiado (429) ou respondido pelo próprio gate não
// entra no histórico: quem ainda não passou não fez caminho nenhum (ST-392). Qualquer falha aqui vira ausência
// de sinal: o sinal só aperta (BK-F41). Uma recarga da configuração para off desliga na hora.
func (g *Gate) observeFlow(e *eval) (sig *FlowSignal) {
	if g.flow == nil || e.cfg == nil || e.cfg.Flow.Mode != "monitor" || e.route == nil {
		return nil
	}
	defer func() {
		if r := recover(); r != nil {
			log.Printf("flow: falha ao avaliar o caminho, pedido segue sem sinal: %v", r)
			sig = nil
		}
	}()
	var jkt *string
	if e.proof != nil {
		jkt = &e.proof.JKT
	}
	s := g.flow.Observe(flowEvent(&e.cfg.Flow, e.req, e.path, jkt, g.clock()))
	return &FlowSignal{Level: s.Level.String(), Reason: s.Reason, Step: s.Step}
}

// flowEvent traduz o pedido para o que o módulo de caminho vê: nomes de parâmetros da query, nunca valores;
// a sessão é o hash da chave do aparelho (quando há prova de posse) ou do cookie de sessão; a origem é o
// último salto de x-forwarded-for, o que a borda escreveu. O corpo não é visto no ext_authz.
func flowEvent(c *FlowConfig, req *CheckRequest, path string, jkt *string, now time.Time) flow.Event {
	ev := flow.Event{Time: now, Method: strings.ToUpper(req.Method), Path: path,
		FetchDest: first(req.Headers["sec-fetch-dest"]), FetchSite: first(req.Headers["sec-fetch-site"])}
	if q := strings.IndexByte(req.RawPath, '?'); q >= 0 {
		if vals, err := url.ParseQuery(req.RawPath[q+1:]); err == nil {
			for k := range vals {
				ev.Params = append(ev.Params, k)
			}
			sort.Strings(ev.Params)
		}
	}
	if xff := req.Headers["x-forwarded-for"]; len(xff) > 0 {
		hops := strings.Split(xff[len(xff)-1], ",")
		ev.Origin = strings.TrimSpace(hops[len(hops)-1])
	}
	switch {
	case jkt != nil:
		ev.Session = opaque("jkt:" + *jkt)
	case c.SessionCookie != "":
		for _, line := range req.Headers["cookie"] {
			for _, kv := range strings.Split(line, ";") {
				if n, v, ok := strings.Cut(strings.TrimSpace(kv), "="); ok && n == c.SessionCookie && v != "" {
					ev.Session = opaque("cookie:" + v)
				}
			}
		}
	}
	return ev
}

func first(v []string) string {
	if len(v) == 0 {
		return ""
	}
	return v[0]
}

func opaque(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:8])
}
