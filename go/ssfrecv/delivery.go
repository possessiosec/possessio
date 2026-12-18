// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package ssfrecv

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log"
	"mime"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"possessiosec.com/possessio/go/jsonstrict"
	"possessiosec.com/possessio/go/server"
)

// MaxSET é o maior SET aceito.
const MaxSET = 64 * 1024

// Push atende a entrega push do RFC 8935 (BK-RV02): POST application/secevent+jwt, 202 sem corpo quando aceito,
// 400 com {"err","description"} quando o SET é recusado, 503 quando o armazenamento falha (o transmissor reenvia).
type Push struct {
	R   *Receiver
	Log func(Outcome, error)
}

func (p *Push) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("allow", "POST")
		w.WriteHeader(405)
		return
	}
	if mt, _, err := mime.ParseMediaType(r.Header.Get("content-type")); err != nil || mt != "application/secevent+jwt" {
		pushErr(w, 400, &Error{"invalid_request", "content-type must be application/secevent+jwt"})
		return
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, MaxSET+1))
	if err != nil || len(raw) > MaxSET {
		pushErr(w, 400, &Error{"invalid_request", "body too large"})
		return
	}
	out, err := p.R.Process(strings.TrimSpace(string(raw)))
	if p.Log != nil {
		p.Log(out, err)
	}
	var se *Error
	switch {
	case err == nil:
		w.Header().Set("cache-control", "no-store")
		w.WriteHeader(202)
	case errors.As(err, &se):
		pushErr(w, 400, se)
	default:
		w.Header().Set("retry-after", "5")
		w.WriteHeader(503)
	}
}

func pushErr(w http.ResponseWriter, status int, e *Error) {
	b := []byte(errJSON(e.Code, e.Description))
	w.Header().Set("content-type", "application/json")
	w.Header().Set("content-language", "en")
	w.Header().Set("cache-control", "no-store")
	w.WriteHeader(status)
	_, _ = w.Write(b) // resposta curta ao transmissor; falha de escrita é conexão caída
}

// Poll busca SETs pelo RFC 8936 (BK-RV03): POST JSON com ack dos aceitos e setErrs dos recusados; SET que falhou
// por armazenamento não é confirmado nem recusado, e volta no próximo pedido.
type Poll struct {
	R        *Receiver
	Endpoint string
	Token    func() (string, error) // bearer do transmissor, lido a cada pedido (rotação sem reinício)
	Client   *http.Client
	Interval time.Duration
	Log      func(Outcome, error)
}

// Run consulta até ctx acabar.
func (p *Poll) Run(ctx context.Context) {
	ack := []string{}
	errs := map[string]map[string]string{}
	for ctx.Err() == nil {
		more, err := p.once(ctx, &ack, errs)
		if err != nil {
			log.Printf("possessio-gate: ssf poll: %v", err)
		}
		if more && err == nil {
			continue
		}
		select {
		case <-ctx.Done():
		case <-time.After(p.Interval):
		}
	}
}

func (p *Poll) once(ctx context.Context, ack *[]string, errs map[string]map[string]string) (bool, error) {
	tok, err := p.Token()
	if err != nil {
		return false, err
	}
	b := pollBody(*ack, errs)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, p.Endpoint, bytes.NewReader(b))
	if err != nil {
		return false, err
	}
	req.Header.Set("content-type", "application/json")
	req.Header.Set("accept", "application/json")
	req.Header.Set("authorization", "Bearer "+tok)
	if len(errs) > 0 {
		req.Header.Set("content-language", "en")
	}
	resp, err := p.Client.Do(req)
	if err != nil {
		return false, err
	}
	defer func() { _ = resp.Body.Close() }() // corpo de resposta: nada a perder no fechamento
	if resp.StatusCode != 200 {
		return false, errors.New("transmissor respondeu " + resp.Status)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return false, err
	}
	// ack e setErrs foram entregues com este pedido
	*ack = (*ack)[:0]
	for k := range errs {
		delete(errs, k)
	}
	m, err := jsonstrict.ParseObject(string(raw))
	if err != nil {
		return false, errors.New("resposta do poll não é JSON")
	}
	sets, _ := m["sets"].(map[string]any)
	for jti, v := range sets {
		s, _ := v.(string)
		out, err := p.R.Process(s)
		if p.Log != nil {
			p.Log(out, err)
		}
		var se *Error
		switch {
		case err == nil:
			*ack = append(*ack, jti)
		case errors.As(err, &se):
			errs[jti] = map[string]string{"err": se.Code, "description": se.Description}
		}
	}
	more, _ := m["moreAvailable"].(bool)
	return more || len(*ack) > 0 || len(errs) > 0, nil
}

func errJSON(code, description string) string {
	return `{"err":` + server.Quote(code) + `,"description":` + server.Quote(description) + `}`
}

// pollBody escreve o pedido do RFC 8936 §2.4 sem encoding/json (pacote de entrada de segurança, S-0015 §7).
func pollBody(ack []string, errs map[string]map[string]string) []byte {
	var b strings.Builder
	b.WriteString(`{"maxEvents":` + strconv.Itoa(100) + `,"returnImmediately":true`)
	if len(ack) > 0 {
		b.WriteString(`,"ack":[`)
		for i, j := range ack {
			if i > 0 {
				b.WriteByte(',')
			}
			b.WriteString(server.Quote(j))
		}
		b.WriteByte(']')
	}
	if len(errs) > 0 {
		keys := make([]string, 0, len(errs))
		for k := range errs {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		b.WriteString(`,"setErrs":{`)
		for i, k := range keys {
			if i > 0 {
				b.WriteByte(',')
			}
			b.WriteString(server.Quote(k) + ":" + errJSON(errs[k]["err"], errs[k]["description"]))
		}
		b.WriteByte('}')
	}
	b.WriteByte('}')
	return []byte(b.String())
}
