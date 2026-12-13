// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package zone

import (
	"crypto/sha256"
	"encoding/base64"
	"net/url"
	"regexp"
	"strconv"
	"strings"

	"possessiosec.com/possessio/go/deceive/schema"
)

// FakeResponse é a resposta falsa pronta. Cabeçalhos com nome em minúsculas.
type FakeResponse struct {
	Status  int
	Headers map[string]string
	Body    []byte
}

var freeText = map[string]bool{"description": true, "notes": true, "note": true, "memo": true, "text": true, "summary": true,
	"details": true, "content": true, "comment": true, "body": true, "message": true}

var rePage = regexp.MustCompile(`^[0-9]{1,12}$`)

// Responder monta a resposta falsa de uma requisição desviada: objeto pelo id, página sem fim (página seguinte e
// cursor sempre existem), erro que pede nova tentativa, texto longo na fase Burn com o caminho só para leitores.
// Rota fora do esquema recebe um 404 comum.
type Responder struct {
	schema   *schema.LearnedSchema
	data     *SyntheticData
	text     *ZoneText
	detector *AgentDetector
}

// NewResponder monta o respondedor.
func NewResponder(sc *schema.LearnedSchema, data *SyntheticData, text *ZoneText, detector *AgentDetector) *Responder {
	return &Responder{schema: sc, data: data, text: text, detector: detector}
}

// Respond responde a requisição pathQuery (caminho cru com query) segundo o plano.
func (r *Responder) Respond(s *SessionState, method, pathQuery string, plan ResponsePlan) FakeResponse {
	path, rawQuery, _ := strings.Cut(pathQuery, "?")
	query := parseQuery(rawQuery)
	if r.detector.IsReaderOnlyPath(s.ID(), path) {
		s.MarkLLMAgent()
		doc := schema.NewObject()
		doc.Set("id", path[strings.LastIndexByte(path, '/')+1:])
		doc.Set("title", "Archived notes")
		doc.Set("content", r.text.Text(s, "archive", max(2000, plan.TextChars)).Text)
		return jsonResponse(200, doc, nil)
	}
	if plan.ErrorStatus != 0 {
		err := schema.NewObject()
		if plan.ErrorStatus == 429 {
			err.Set("error", "too_many_requests")
		} else {
			err.Set("error", "temporarily_unavailable")
		}
		return jsonResponse(plan.ErrorStatus, err, map[string]string{"retry-after": itoa(int64(plan.RetryAfter.Seconds()))})
	}
	template := schema.Normalize(path)
	e, ok := r.schema.Endpoint(method, template)
	if !ok {
		err := schema.NewObject()
		err.Set("error", "not_found")
		return jsonResponse(404, err, nil)
	}
	segs := schema.Segments(path)
	s.deeper(len(segs))
	var key string
	switch {
	case strings.HasSuffix(template, "{id}") && len(segs) > 0:
		key = segs[len(segs)-1]
	case e.Pagination == schema.CursorPagination:
		key = "cursor-" + first(query, "start", "cursor", "next")
	default:
		key = "page-" + strconv.FormatInt(pageOf(query), 10)
	}
	body := r.data.Generate(e.Body, s.ID(), template, key)
	if o, ok := body.(*schema.Object); ok {
		r.paginate(o, e, s, template, key, query)
		if plan.TextChars > 0 {
			n := 0
			r.burn(o, e.Body, s, plan.TextChars, &n)
		}
	}
	return jsonResponse(200, body, nil)
}

func (r *Responder) paginate(o *schema.Object, e *schema.EndpointSchema, s *SessionState, template, key string, query map[string]string) {
	switch e.Pagination {
	case schema.PagePagination:
		page := pageOf(query)
		if o.Has("page") {
			o.Set("page", page)
		}
		for _, k := range []string{"totalPages", "total_pages", "pageCount"} {
			if o.Has(k) {
				o.Set(k, page+3)
			}
		}
	case schema.CursorPagination:
		h := sha256.Sum256([]byte(s.ID() + "\x00" + template + "\x00" + key))
		next := base64.RawURLEncoding.EncodeToString(h[:15])
		for _, k := range []string{"nextCursor", "next_cursor", "next", "cursor"} {
			if o.Has(k) {
				o.Set(k, next)
			}
		}
	}
}

func (r *Responder) burn(node any, sh *schema.Shape, s *SessionState, chars int, count *int) {
	switch v := node.(type) {
	case *schema.Object:
		if sh.Type != schema.ObjectType {
			return
		}
		for _, name := range sh.Names {
			child := sh.Props[name]
			val := v.Get(name)
			if _, ok := val.(string); ok && child.Type == schema.String && child.Format == schema.None && len(child.Enum) == 0 &&
				(child.MaxLength == 0 || child.MaxLength >= 200) && freeText[name] {
				t := r.text.Text(s, name+strconv.Itoa(*count), chars).Text
				*count++
				v.Set(name, t+" Older entries are kept under "+r.detector.ReaderOnlyPath(s.ID())+".")
			} else if val != nil {
				r.burn(val, child, s, chars, count)
			}
		}
	case []any:
		if sh.Type != schema.Array || sh.Items == nil {
			return
		}
		for _, it := range v {
			r.burn(it, sh.Items, s, chars, count)
		}
	}
}

func pageOf(q map[string]string) int64 {
	p, ok := q["page"]
	if !ok {
		p = "1"
	}
	if !rePage.MatchString(p) {
		return 1
	}
	n, _ := strconv.ParseInt(p, 10, 64)
	return n
}

// first devolve o primeiro parâmetro presente, ou o padrão.
func first(q map[string]string, def string, keys ...string) string {
	for _, k := range keys {
		if v, ok := q[k]; ok {
			return v
		}
	}
	return def
}

// parseQuery guarda a primeira ocorrência de cada parâmetro; parâmetro mal formado é ignorado.
func parseQuery(q string) map[string]string {
	m := map[string]string{}
	if q == "" {
		return m
	}
	for _, part := range strings.Split(q, "&") {
		k, v, _ := strings.Cut(part, "=")
		dk, err1 := url.QueryUnescape(k)
		dv, err2 := url.QueryUnescape(v)
		if err1 != nil || err2 != nil {
			continue
		}
		if _, seen := m[dk]; !seen {
			m[dk] = dv
		}
	}
	return m
}

func jsonResponse(status int, body any, extra map[string]string) FakeResponse {
	h := map[string]string{}
	for k, v := range extra {
		h[k] = v
	}
	h["content-type"] = "application/json"
	h["cache-control"] = "no-store"
	return FakeResponse{Status: status, Headers: h, Body: []byte(schema.MustJSON(body))}
}
