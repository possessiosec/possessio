// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package vault

import (
	"bytes"
	"encoding/json"
	"io"
	"net/url"
	"strings"

	"possessiosec.com/possessio/go/telemetry"
)

// Redacted fica no lugar de um valor que o cofre nunca guarda (BK-EV09): valor de cabeçalho de credencial, parâmetro,
// segmento de caminho, campo ou corpo com cara de segredo. Na query, no caminho e no corpo de formulário vai escapado.
const Redacted = "[redacted]"

var redactedEsc = url.QueryEscape(Redacted)

// CredentialHeaders são os cabeçalhos de pedido cujo valor nunca chega ao cofre, nem cifrado (BK-EV09): credencial,
// prova de posse, passe e solução do desafio, sessão DBSC, certificado repassado, asserção de contexto e identidade
// que o gate injeta. Só o nome fica, com Redacted no valor. Nomes em minúsculas.
var CredentialHeaders = map[string]bool{
	"authorization": true, "proxy-authorization": true, "dpop": true, "cookie": true, "set-cookie": true,
	"possessio-context": true, "x-possessio-user": true, "x-possessio-device": true,
	"possessio-pow": true, "possessio-challenge-response": true, "possessio-pass": true, "possessio-pass-cookie": true,
	"secure-session-response": true, "sec-secure-session-id": true, "sec-session-response": true, "sec-session-id": true,
	"x-forwarded-client-cert": true, "x-client-cert": true, "client-cert": true, "client-cert-chain": true,
	"x-api-key": true, "x-csrf-token": true, "x-xsrf-token": true,
}

// Redact devolve o pedido como o cofre o grava (BK-EV09): valor de cabeçalho de credencial sempre trocado por
// Redacted; outros cabeçalhos, segmentos do caminho, parâmetros da query e o corpo passam pela heurística de segredo
// da telemetria (telemetry.LooksSecret, BK-T21) e, quando ela acusa, o valor sai mascarado. Corpo JSON e de
// formulário são mascarados campo a campo; qualquer outro corpo que acuse sai inteiro como Redacted. A resposta é a
// da zona (dados falsos) e fica como está. Pedido sem segredo sai idêntico.
func Redact(r Record) Record {
	r.ReqHeaders = redactHeaders(r.ReqHeaders)
	r.Target = redactTarget(r.Target)
	r.ReqBody = redactBody(r.ReqBody, r.ReqHeaders)
	return r
}

// secret diz se o texto, cru ou desescapado, acusa na heurística.
func secret(s string, unescape func(string) (string, error)) bool {
	if telemetry.LooksSecret(s) {
		return true
	}
	if u, err := unescape(s); err == nil && u != s {
		return telemetry.LooksSecret(u)
	}
	return false
}

// secretName diz se um nome de campo é de credencial pela heurística (token=, password=, authorization:, "d":).
func secretName(k string) bool {
	return telemetry.LooksSecret(k+"=") || telemetry.LooksSecret(k+":") || telemetry.LooksSecret(`"`+k+`":`)
}

func redactHeaders(hs [][2]string) [][2]string {
	if hs == nil {
		return nil
	}
	out := make([][2]string, len(hs))
	for i, h := range hs {
		name := strings.ToLower(h[0])
		if CredentialHeaders[name] || telemetry.LooksSecret(h[1]) || telemetry.LooksSecret(name+"="+h[1]) {
			out[i] = [2]string{h[0], Redacted}
		} else {
			out[i] = h
		}
	}
	return out
}

// redactPairs mascara os pares nome=valor que acusam; nome que acusa sozinho troca o par inteiro. Se o que sobrou
// ainda acusar junto, mascara todos os valores.
func redactPairs(s string) string {
	parts := strings.Split(s, "&")
	out := make([]string, len(parts))
	var rest []string
	for i, kv := range parts {
		name, _, hasValue := strings.Cut(kv, "=")
		switch {
		case !secret(kv, url.QueryUnescape):
			out[i] = kv
			rest = append(rest, kv)
		case secret(name, url.QueryUnescape) || !hasValue:
			out[i] = redactedEsc
		default:
			out[i] = name + "=" + redactedEsc
		}
	}
	if secret(strings.Join(rest, "&"), url.QueryUnescape) {
		for i, kv := range parts {
			name, _, _ := strings.Cut(kv, "=")
			if secret(name, url.QueryUnescape) {
				out[i] = redactedEsc
			} else {
				out[i] = name + "=" + redactedEsc
			}
		}
	}
	return strings.Join(out, "&")
}

func redactTarget(t string) string {
	path, query, hasQuery := strings.Cut(t, "?")
	segs := strings.Split(path, "/")
	var rest []string
	for i, s := range segs {
		if secret(s, url.PathUnescape) {
			segs[i] = redactedEsc
		} else {
			rest = append(rest, s)
		}
	}
	path = strings.Join(segs, "/")
	if secret(strings.Join(rest, "/"), url.PathUnescape) {
		path = "/" + redactedEsc
	}
	if !hasQuery {
		return path
	}
	return path + "?" + redactPairs(query)
}

func redactBody(b []byte, hs [][2]string) []byte {
	if len(b) == 0 {
		return b
	}
	if out, ok := redactJSON(b); ok {
		return out
	}
	form := false
	for _, h := range hs {
		if strings.EqualFold(h[0], "content-type") && strings.Contains(strings.ToLower(h[1]), "application/x-www-form-urlencoded") {
			form = true
		}
	}
	if form {
		if s := redactPairs(string(b)); s != string(b) {
			return []byte(s)
		}
		return b
	}
	if secret(string(b), url.QueryUnescape) {
		return []byte(Redacted)
	}
	return b
}

// redactJSON mascara campo a campo um corpo que é exatamente um valor JSON. ok falso quando não é JSON ou quando uma
// chave acusa sozinha (o chamador decide pelo corpo inteiro). Sem nada a mascarar, devolve o corpo original.
func redactJSON(b []byte) ([]byte, bool) {
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	var v any
	if dec.Decode(&v) != nil {
		return nil, false
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, false
	}
	changed, bad := false, false
	v = walk(v, &changed, &bad)
	if bad {
		return []byte(Redacted), true
	}
	if !changed {
		return b, true
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false) // a carga do atacante fica legível
	if enc.Encode(v) != nil {
		return []byte(Redacted), true
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n")), true
}

func walk(v any, changed, bad *bool) any {
	switch x := v.(type) {
	case map[string]any:
		for k, e := range x {
			if telemetry.LooksSecret(k) {
				*bad = true
			}
			if secretName(k) {
				x[k] = Redacted
				*changed = true
				continue
			}
			x[k] = walk(e, changed, bad)
		}
	case []any:
		for i, e := range x {
			x[i] = walk(e, changed, bad)
		}
	case string:
		if telemetry.LooksSecret(x) {
			*changed = true
			return Redacted
		}
	}
	return v
}
