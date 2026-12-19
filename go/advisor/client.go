// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package advisor

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"possessiosec.com/possessio/go/jsonstrict"
)

// Reply é a resposta crua do provedor: o conteúdo (texto que deve ser JSON) e o uso em tokens.
type Reply struct {
	Content   string
	TokensIn  int64
	TokensOut int64
}

// ErrProvider é qualquer falha de chamada; o detalhe nunca traz conteúdo da resposta.
var ErrProvider = errors.New("advisor: falha do provedor")

func provErr(what string) error { return fmt.Errorf("%w: %s", ErrProvider, what) }

// Client fala o formato de chat compatível com OpenAI (BK-LLM10): POST {base}/chat/completions com saída
// estruturada por esquema JSON, sem ferramentas (BK-LLM14), sem redirecionamento e sem proxy do ambiente.
type Client struct {
	base, model, tokensField, effort string
	key                              string
	http                             *http.Client
}

// NewClient monta o cliente. key pode ser vazia (servidor local sem chave).
func NewClient(p Provider, key string) *Client {
	t := &http.Transport{Proxy: nil, ForceAttemptHTTP2: true, MaxIdleConns: 2, IdleConnTimeout: 30 * time.Second,
		ResponseHeaderTimeout: time.Duration(p.TimeoutSeconds) * time.Second}
	return &Client{
		base: strings.TrimRight(p.BaseURL, "/"), model: p.Model, tokensField: p.MaxTokensField, effort: p.ReasoningEffort, key: key,
		http: &http.Client{Transport: t, Timeout: time.Duration(p.TimeoutSeconds) * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }},
	}
}

// Complete faz uma chamada. Uma única nova tentativa em 429 ou 5xx (BK-LLM15).
func (c *Client) Complete(ctx context.Context, name, system, user string, schema *Schema, maxTokens int) (Reply, error) {
	if maxTokens <= 0 || maxTokens > MaxOutputTokens {
		maxTokens = MaxOutputTokens
	}
	body := map[string]any{
		"model": c.model,
		"messages": []map[string]string{
			{"role": "system", "content": system},
			{"role": "user", "content": user},
		},
		"response_format": map[string]any{"type": "json_schema", "json_schema": map[string]any{
			"name": name, "strict": true, "schema": schema.JSONSchema()}},
		c.tokensField: maxTokens,
		"stream":      false,
	}
	if c.effort != "" {
		body["reasoning_effort"] = c.effort
	} else {
		body["temperature"] = 0
	}
	raw, err := marshal(body)
	if err != nil {
		return Reply{}, provErr("montar pedido")
	}
	var last error
	for attempt := 0; attempt < 2; attempt++ {
		r, retry, err := c.once(ctx, raw)
		if err == nil {
			return r, nil
		}
		last = err
		if !retry || ctx.Err() != nil {
			break
		}
	}
	return Reply{}, last
}

func (c *Client) once(ctx context.Context, raw []byte) (Reply, bool, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.base+"/chat/completions", bytes.NewReader(raw))
	if err != nil {
		return Reply{}, false, provErr("pedido")
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	if c.key != "" {
		req.Header.Set("Authorization", "Bearer "+c.key)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return Reply{}, true, provErr("transporte")
	}
	defer func() { _ = resp.Body.Close() }()
	b, err := io.ReadAll(io.LimitReader(resp.Body, MaxResponseBytes+1))
	if err != nil || len(b) > MaxResponseBytes {
		return Reply{}, false, provErr("resposta grande ou cortada")
	}
	if resp.StatusCode == 429 || resp.StatusCode >= 500 {
		return Reply{}, true, provErr(fmt.Sprintf("status %d", resp.StatusCode))
	}
	if resp.StatusCode != 200 {
		return Reply{}, false, provErr(fmt.Sprintf("status %d", resp.StatusCode))
	}
	return parseReply(b)
}

func parseReply(b []byte) (Reply, bool, error) {
	m, err := jsonstrict.ParseObject(string(b))
	if err != nil {
		return Reply{}, false, provErr("JSON da resposta")
	}
	choices, _ := m["choices"].([]any)
	if len(choices) == 0 {
		return Reply{}, false, provErr("sem escolha")
	}
	ch, _ := choices[0].(map[string]any)
	if fr, _ := ch["finish_reason"].(string); fr != "" && fr != "stop" {
		return Reply{}, false, provErr("término " + clip(fr, 32))
	}
	msg, _ := ch["message"].(map[string]any)
	if msg == nil {
		return Reply{}, false, provErr("sem mensagem")
	}
	if r, ok := msg["refusal"].(string); ok && r != "" {
		return Reply{}, false, provErr("recusa do modelo")
	}
	if tc, ok := msg["tool_calls"]; ok && tc != nil {
		return Reply{}, false, provErr("chamada de ferramenta")
	}
	content, ok := msg["content"].(string)
	if !ok || content == "" {
		return Reply{}, false, provErr("conteúdo vazio")
	}
	r := Reply{Content: content}
	if u, ok := m["usage"].(map[string]any); ok {
		r.TokensIn, _ = u["prompt_tokens"].(int64)
		r.TokensOut, _ = u["completion_tokens"].(int64)
	}
	return r, false, nil
}
