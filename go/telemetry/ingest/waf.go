// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package ingest

import (
	"regexp"
	"strconv"
	"strings"
	"time"

	"possessiosec.com/possessio/go/telemetry"
)

// WAF lê o log do possessio-waf (S-0021, BK-WAF20..WAF22): uma linha por casamento de regra, sem valor da
// requisição, e as linhas de modo e de alarme do processo. O Coraza roda com SecAuditEngine Off, então não há audit
// log JSON; o ingestor Coraza fica para implantações com outro filtro (telemetry-questions.md Q16).
// O formato de casamento é o de go/waf.ParseWAFLine na feat/waf; o caminho da linha nunca sai (BK-T20).
type WAF struct {
	mode    string // monitor ou enforce, da última linha de modo vista
	Ignored int
}

// wafLogTS é o prefixo de log.LstdFlags: data e hora em UTC e um espaço.
const wafLogTS = `[0-9]{4}/[0-9]{2}/[0-9]{2} [0-9]{2}:[0-9]{2}:[0-9]{2} `

var (
	wafMatchRe = regexp.MustCompile(`possessio-waf rule=([0-9]{1,9}) severity=([a-z]{1,16}) disruptive=(true|false) tx="([A-Za-z0-9._:-]{1,128})" path="([^"]{0,256})"$`)
	// Linhas de controle: só no formato exato do log.Logger do processo (LstdFlags|LUTC, go/cmd/possessio-waf), ancoradas
	// do início ao fim; o mesmo texto dentro de outra linha (um path, uma linha do Envoy) não troca modo nem forja alarme.
	wafModeRe    = regexp.MustCompile(`^` + wafLogTS + `possessio-waf: mode=(monitor|enforce) rule_set=[A-Za-z0-9._:/+-]{1,128}$`)
	wafChangeRe  = regexp.MustCompile(`^` + wafLogTS + `possessio-waf: mode change (monitor|enforce) -> (monitor|enforce)$`)
	wafUnreadRe  = regexp.MustCompile(`^` + wafLogTS + `possessio-waf: ALARM mode file unreadable, keeping mode=(monitor|enforce): .*$`)
	wafCompileRe = regexp.MustCompile(`^` + wafLogTS + `possessio-waf: ALARM cannot compile mode=(monitor|enforce), keeping mode=(monitor|enforce): .*$`)
	// Modelo positivo julgado com outra chave (BK-PM13): observa em vez de recusar tudo; os ids não são a chave.
	wafPosKeyRe   = regexp.MustCompile(`^` + wafLogTS + `possessio-waf: ALARM positive key mismatch: model [0-9a-f]{16} key=([0-9a-f]{16}|none) in use key=[0-9a-f]{16}, observing$`)
	wafPosFilesRe = regexp.MustCompile(`^` + wafLogTS + `possessio-waf: ALARM positive model [0-9a-f]{16} does not judge files yet, the rest is judged: file types from [0-9]+ of [0-9]+ requests and [0-9]+ of [0-9]+ sources, none above [0-9.]+%; keep learning$`)
	goLogTimeRe   = regexp.MustCompile(`^([0-9]{4}/[0-9]{2}/[0-9]{2} [0-9]{2}:[0-9]{2}:[0-9]{2}) `)
	envoyTimeRe   = regexp.MustCompile(`^\[([0-9]{4}-[0-9]{2}-[0-9]{2} [0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{3})\]`)
)

func wafTime(line string) time.Time {
	if g := goLogTimeRe.FindStringSubmatch(line); g != nil {
		if t, err := time.Parse("2006/01/02 15:04:05", g[1]); err == nil {
			return t
		}
	}
	if g := envoyTimeRe.FindStringSubmatch(line); g != nil {
		if t, err := time.Parse("2006-01-02 15:04:05.000", g[1]); err == nil {
			return t
		}
	}
	return time.Time{}
}

// blocking repete waf.Match.Blocking: a avaliação de anomalia de entrada do CRS, ou regra disruptiva fora da faixa do CRS.
func blocking(rule int, disruptive bool) bool {
	return rule == 949110 || rule == 949111 || (disruptive && (rule < 900000 || rule > 999999))
}

// Parse implementa Parser.
func (w *WAF) Parse(line string) ([]telemetry.Raw, error) {
	if len(line) > MaxLine {
		return nil, ErrLine
	}
	line = strings.TrimRight(line, "\r\n")
	at := wafTime(line)
	if g := wafMatchRe.FindStringSubmatch(line); g != nil {
		id, _ := strconv.Atoi(g[1])
		sev, ok := severityNames[strings.ToUpper(g[2])]
		block := blocking(id, g[3] == "true")
		attrs := map[string]any{"tx": g[4], "rules": g[1], "blocking": block, "interrupted": block && w.mode == "enforce"}
		if ok {
			attrs["waf_severity"] = sev
		}
		if w.mode != "" {
			attrs["engine"] = w.mode
		}
		r := telemetry.Raw{Source: "waf", Type: "waf.match", Reason: "waf.RULE_MATCH", Level: "notice", Outcome: "info", At: at, Component: "waf", Attrs: attrs}
		switch {
		case block && w.mode == "enforce":
			r.Reason, r.Level, r.Outcome = "waf.INTERRUPTED", "error", "deny"
		case block:
			r.Reason, r.Level, r.Outcome = "waf.WOULD_BLOCK", "warning", "monitor_allow"
		}
		return []telemetry.Raw{r}, nil
	}
	if g := wafChangeRe.FindStringSubmatch(line); g != nil {
		w.mode = g[2]
		return []telemetry.Raw{{Source: "waf", Type: "waf.mode_change", Outcome: "change", Level: "warning", At: at, Component: "waf",
			Reason: "waf." + strings.ToUpper(g[1]) + "_TO_" + strings.ToUpper(g[2]), Attrs: map[string]any{"from": g[1], "to": g[2]}}}, nil
	}
	if g := wafModeRe.FindStringSubmatch(line); g != nil {
		w.mode = g[1]
		return nil, nil
	}
	for _, a := range []struct {
		re   *regexp.Regexp
		code string
	}{{wafUnreadRe, "MODE_FILE_UNREADABLE"}, {wafCompileRe, "MODE_COMPILE_FAILED"}} {
		if g := a.re.FindStringSubmatch(line); g != nil {
			mode := g[len(g)-1]
			w.mode = mode
			return []telemetry.Raw{{Source: "waf", Type: "waf.alarm", Outcome: "alert", Level: "alert", At: at, Component: "waf", Reason: "waf." + a.code,
				Attrs: map[string]any{"alarm": strings.ToLower(a.code), "mode": mode}}}, nil
		}
	}
	if wafPosKeyRe.MatchString(line) {
		return []telemetry.Raw{{Source: "waf", Type: "waf.alarm", Outcome: "alert", Level: "alert", At: at, Component: "waf",
			Reason: "waf.POSITIVE_KEY_MISMATCH", Attrs: map[string]any{"alarm": "positive_key_mismatch"}}}, nil
	}
	if wafPosFilesRe.MatchString(line) {
		return []telemetry.Raw{{Source: "waf", Type: "waf.alarm", Outcome: "alert", Level: "alert", At: at, Component: "waf",
			Reason: "waf.POSITIVE_NO_FILE_TYPES", Attrs: map[string]any{"alarm": "positive_no_file_types"}}}, nil
	}
	w.Ignored++
	return nil, nil
}
