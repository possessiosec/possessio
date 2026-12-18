// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package gate

import (
	"net/http"
	"strconv"
	"strings"

	"possessiosec.com/possessio/go/server"
)

// Formatos do corpo das negativas que o próprio gate produz (BK-PD01).
const (
	ErrorsJSON    = "json"    // {"error": "..."}, o de sempre
	ErrorsProblem = "problem" // RFC 9457: application/problem+json com o mesmo "error" como membro de extensão
)

// problem reescreve o corpo JSON de uma negativa do gate como Problem Details (RFC 9457, BK-PD02). O membro "error"
// continua lá, com o mesmo valor, para os SDKs e clientes que já o leem; o motivo interno só aparece onde já
// aparecia (503). type é about:blank: o problema é o do status HTTP, e o "error" diz qual (RFC 9457 §4.2.1).
// Resposta do legado nunca passa por aqui: só Decision de deny ou indisponível do gate.
func problem(cfg *Config, status int, body string, h map[string]string) (string, map[string]string) {
	if cfg == nil || cfg.Errors != ErrorsProblem || !strings.HasPrefix(body, "{") {
		return body, h
	}
	title := http.StatusText(status)
	if title == "" {
		title = "Error"
	}
	out := `{"type":"about:blank","title":` + server.Quote(title) + `,"status":` + strconv.Itoa(status) + `,` + body[1:]
	hh := make(map[string]string, len(h)+1)
	for k, v := range h {
		hh[k] = v
	}
	hh["content-type"] = "application/problem+json"
	return out, hh
}

func parseErrors(r *reader, root map[string]any) (string, error) {
	m := r.obj(root, "errors", false)
	if r.err != nil || m == nil {
		return ErrorsJSON, r.err
	}
	f := r.str(m, "format", true)
	if r.err != nil {
		return "", r.err
	}
	if f != ErrorsJSON && f != ErrorsProblem {
		return "", cerr("ERRORS", "errors.format é json ou problem")
	}
	return f, nil
}
