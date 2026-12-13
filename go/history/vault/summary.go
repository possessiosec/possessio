// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package vault

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/url"
	"sort"
	"strings"
	"time"

	"possessiosec.com/possessio/go/guard"
	"possessiosec.com/possessio/go/history"
	"possessiosec.com/possessio/go/jsonstrict"
)

// SummaryFormat é o formato do resumo do ataque (§7).
const SummaryFormat = "possessio-deceive-summary/1"

// TemplateCount é um modelo de caminho com a contagem.
type TemplateCount struct {
	Method   string `json:"method"`
	Template string `json:"template"`
	Count    int    `json:"count"`
}

// Summary é o resumo de uma sessão do atacante, sem corpo.
type Summary struct {
	Format    string          `json:"format"`
	Session   string          `json:"session"`
	First     string          `json:"first"`
	Last      string          `json:"last"`
	Requests  int             `json:"requests"`
	Methods   map[string]int  `json:"methods"`
	Templates []TemplateCount `json:"templates"`
	Params    []string        `json:"params"`
	Statuses  map[string]int  `json:"statuses"`
}

// Summarize resume os registros (textos claros de Open) de uma sessão.
func Summarize(session string, plaintexts [][]byte) (Summary, []Record) {
	s := Summary{Format: SummaryFormat, Session: session, Methods: map[string]int{}, Statuses: map[string]int{}}
	idx := map[string]*TemplateCount{}
	params := map[string]bool{}
	var recs []Record
	for _, pt := range plaintexts {
		r, ok := parseRecord(pt)
		if !ok {
			continue
		}
		recs = append(recs, r)
		s.Requests++
		at := r.At.UTC().Format(history.TimeLayout)
		if s.First == "" || at < s.First {
			s.First = at
		}
		if at > s.Last {
			s.Last = at
		}
		m := strings.ToUpper(r.Method)
		s.Methods[m]++
		s.Statuses[fmt.Sprint(r.Status)]++
		path, query, _ := strings.Cut(r.Target, "?")
		tpl, names := history.SplitNormalized(history.NormalizePath(path, history.QueryNames(query)))
		for _, n := range names {
			params[n] = true
		}
		k := m + " " + tpl
		if idx[k] == nil {
			idx[k] = &TemplateCount{Method: m, Template: tpl}
		}
		idx[k].Count++
	}
	for _, t := range idx {
		s.Templates = append(s.Templates, *t)
	}
	sort.Slice(s.Templates, func(i, j int) bool {
		if s.Templates[i].Count != s.Templates[j].Count {
			return s.Templates[i].Count > s.Templates[j].Count
		}
		return s.Templates[i].Method+s.Templates[i].Template < s.Templates[j].Method+s.Templates[j].Template
	})
	for p := range params {
		s.Params = append(s.Params, p)
	}
	sort.Strings(s.Params)
	return s, recs
}

// Candidates monta um candidato a patch virtual do guard por rota do contrato que a sessão tocou (BK-EV07):
// block_route em monitor, validade de 14 dias, o primeiro pedido do atacante naquela rota como evidência. Só imprime;
// nada é carregado (alguém revisa, assina e carrega, BK-G30). Cada candidato compila com guard.CompilePatch.
// A evidência sai em texto claro, então o pedido passa de novo por Redact (BK-EV10), também para registros gravados
// antes dela: query e corpo com cara de segredo saem mascarados, corpo mascarado inteiro fica de fora e um pedido
// cujo caminho mascarado não casa mais com a rota não vira candidato.
func Candidates(session string, recs []Record, c *guard.ContractSet, now time.Time) ([]json.RawMessage, error) {
	seen := map[string]bool{}
	var out []json.RawMessage
	for _, r := range recs {
		r = Redact(r)
		rc := routeOf(c, r)
		if rc == nil || seen[rc.Key()] {
			continue
		}
		seen[rc.Key()] = true
		hs := make([][2]string, 0, len(r.ReqHeaders))
		for _, h := range r.ReqHeaders {
			if strings.EqualFold(h[0], "content-type") {
				hs = append(hs, h)
			}
		}
		ev := map[string]any{"method": strings.ToUpper(r.Method), "target": r.Target, "headers": hs}
		if len(r.ReqBody) > 0 && string(r.ReqBody) != Redacted {
			ev["body"] = string(r.ReqBody)
		}
		short := session
		if len(short) > 12 {
			short = short[:12]
		}
		p := map[string]any{
			"id":         fmt.Sprintf("VP-DECEIVE-%s-%d", short, len(out)+1),
			"reference":  "possessio-deceive-summary:" + session,
			"target":     map[string]any{"application": c.Application, "release": c.Release, "route": rc.Key()},
			"action":     "block_route",
			"mode":       "monitor",
			"owner":      "unassigned",
			"issued_at":  now.UTC().Format(time.RFC3339),
			"expires_at": now.Add(14 * 24 * time.Hour).UTC().Format(time.RFC3339),
			"evidence":   ev,
		}
		b, err := json.Marshal(p)
		if err != nil {
			return nil, err
		}
		if _, err := guard.CompilePatch(b, c); err != nil {
			return nil, fmt.Errorf("vault: candidate for %s does not compile: %w", rc.Key(), err)
		}
		out = append(out, b)
	}
	return out, nil
}

// parseRecord lê um texto claro do cofre com o parser estrito (jsonstrict): membro duplicado, membro desconhecido,
// tipo errado ou lixo depois do objeto recusam o registro inteiro.
func parseRecord(pt []byte) (Record, bool) {
	m, err := jsonstrict.ParseObject(string(pt))
	if err != nil {
		return Record{}, false
	}
	var r Record
	ok := true
	str := func(k string) string {
		s, isStr := m[k].(string)
		ok = ok && isStr
		return s
	}
	flag := func(k string) bool {
		b, isBool := m[k].(bool)
		ok = ok && isBool
		return b
	}
	bin := func(k string) []byte {
		switch v := m[k].(type) {
		case nil:
			ok = ok && hasKey(m, k)
			return nil
		case string:
			b, err := base64.StdEncoding.DecodeString(v)
			ok = ok && err == nil
			return b
		}
		ok = false
		return nil
	}
	headers := func(k string) [][2]string {
		v, present := m[k]
		if !present {
			ok = false
			return nil
		}
		if v == nil {
			return nil
		}
		list, isList := v.([]any)
		if !isList {
			ok = false
			return nil
		}
		out := make([][2]string, 0, len(list))
		for _, e := range list {
			kv, isPair := e.([]any)
			if !isPair || len(kv) != 2 {
				ok = false
				return nil
			}
			name, okN := kv[0].(string)
			val, okV := kv[1].(string)
			if !okN || !okV {
				ok = false
				return nil
			}
			out = append(out, [2]string{name, val})
		}
		return out
	}
	if len(m) != len(recordKeys) {
		return Record{}, false
	}
	for _, k := range recordKeys {
		if !hasKey(m, k) {
			return Record{}, false
		}
	}
	at, err := time.Parse(time.RFC3339Nano, str("at"))
	ok = ok && err == nil
	r.At = at
	r.Method, r.Target = str("method"), str("target")
	r.ReqHeaders, r.ReqBody, r.ReqTruncated = headers("req_headers"), bin("req_body"), flag("req_truncated")
	status, isInt := m["status"].(int64)
	if !isInt || status < 0 || status > 999 {
		return Record{}, false
	}
	r.Status = int(status)
	r.RespHeaders, r.RespBody, r.RespTruncated = headers("resp_headers"), bin("resp_body"), flag("resp_truncated")
	if !ok {
		return Record{}, false
	}
	return r, true
}

// recordKeys são os membros de Record, todos sempre escritos por json.Marshal.
var recordKeys = []string{"at", "method", "target", "req_headers", "req_body", "req_truncated", "status", "resp_headers",
	"resp_body", "resp_truncated"}

func hasKey(m map[string]any, k string) bool { _, ok := m[k]; return ok }

// routeOf acha a rota do contrato que casa método e caminho (segmentos {x} casam qualquer valor não vazio).
func routeOf(c *guard.ContractSet, r Record) *guard.RouteContract {
	path, _, _ := strings.Cut(r.Target, "?")
	if p, err := url.PathUnescape(path); err == nil {
		path = p
	}
	raw := strings.Split(strings.Trim(path, "/"), "/")
	for _, rc := range c.Routes {
		if !strings.EqualFold(rc.Method, r.Method) {
			continue
		}
		tpl := strings.Split(strings.Trim(rc.Path, "/"), "/")
		if len(tpl) != len(raw) {
			continue
		}
		ok := true
		for i, t := range tpl {
			if strings.HasPrefix(t, "{") && strings.HasSuffix(t, "}") {
				ok = ok && raw[i] != ""
			} else {
				ok = ok && t == raw[i]
			}
		}
		if ok {
			return rc
		}
	}
	return nil
}
