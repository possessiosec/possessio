// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package battery

// DoS de camada 7 contra a borda de referência (deploy/envoy/envoy.yaml): a botnet abaixo do balde de cada endereço
// (ST-290), clientes lentos e abuso de HTTP/2 (ST-295), o legado preso por pedidos lentos (ST-296) e o WAF que cai
// antes do backend (ST-299). Cada caso confere na configuração que a borda entrega o limite que a regra pede e,
// como controle negativo, que tirar o limite reprova. A medição com carga real é a de deploy/lab/l7.

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"
)

// l7Num lê o primeiro "chave: número" (ou duração em s) depois de from no texto.
func l7Num(s, key string) (int, bool) {
	m := regexp.MustCompile(`(?m)^\s*` + regexp.QuoteMeta(key) + `:\s*([0-9]+)(s?)\s*(?:#.*)?$`).FindStringSubmatch(s)
	if m == nil {
		return 0, false
	}
	n, err := strconv.Atoi(m[1])
	return n, err == nil
}

// l7Block é o trecho entre "# possessio-l7:begin name" e o end correspondente.
func l7Block(s, name string) string {
	i := strings.Index(s, "# possessio-l7:begin "+name+"\n")
	if i < 0 {
		return ""
	}
	j := strings.Index(s[i:], "# possessio-l7:end "+name)
	if j < 0 {
		return ""
	}
	return s[i : i+j]
}

type l7Limit struct {
	key string
	max int // o valor configurado tem de existir e ser no máximo max
}

func l7Check(s string, limits []l7Limit) (string, bool) {
	var got []string
	ok := true
	for _, l := range limits {
		n, found := l7Num(s, l.key)
		switch {
		case !found:
			ok = false
			got = append(got, l.key+" AUSENTE")
		case n > l.max:
			ok = false
			got = append(got, fmt.Sprintf("%s=%d ACIMA de %d", l.key, n, l.max))
		default:
			got = append(got, fmt.Sprintf("%s=%d", l.key, n))
		}
	}
	return strings.Join(got, ", "), ok
}

// l7Mutant tira a linha da chave e confere que a checagem reprova.
func l7Mutant(s, key string, check func(string) bool) bool {
	re := regexp.MustCompile(`(?m)^\s*` + regexp.QuoteMeta(key) + `:.*\n`)
	m := re.ReplaceAllString(s, "")
	return m != s && !check(m)
}

func l7Breakers(block string) (maxReq, maxPending int, ok bool) {
	r, ok1 := l7Num(block, "max_requests")
	p, ok2 := l7Num(block, "max_pending_requests")
	return r, p, ok1 && ok2
}

func init() {
	slow := []l7Limit{
		{"request_headers_timeout", int((5 * time.Second).Seconds())}, // slowloris
		{"stream_idle_timeout", 15},
		{"max_request_headers_kb", 32},
		{"per_connection_buffer_limit_bytes", 65536}, // o corpo que o WAF e o gate seguram inteiro (BK-L7-13)
		{"max_concurrent_streams", 100},
		{"initial_stream_window_size", 65536},
		{"initial_connection_window_size", 1048576},
		{"max_outbound_control_frames", 1000},
		{"max_consecutive_inbound_frames_with_empty_payload", 1},
		{"overload.premature_reset_total_stream_count", 100}, // rapid reset (CVE-2023-44487)
		{"overload.premature_reset_min_stream_lifetime_seconds", 1},
	}
	register(
		Case{ID: "BAT-DOS-01", Module: "l7", Attack: "botnet: muitos endereços, cada um abaixo do balde dele, para saturar WAF, gate e legado", Threat: "ST-290, BK-L7-30, BK-L7-32, BK-L7-41",
			Expected: "piso do listener, gerente de sobrecarga que recusa pedidos e conexões, disjuntores no legado e no WAF; sem o gerente de sobrecarga a checagem reprova",
			Run: func(t *testing.T) (string, bool) {
				s := wafRepoFile(t, "deploy/envoy/envoy.yaml")
				check := func(s string) bool {
					_, _, be := l7Breakers(l7Block(s, "backend-breakers"))
					_, _, wf := l7Breakers(l7Block(s, "waf-breakers"))
					return strings.Contains(s, "overload_manager:") && strings.Contains(s, "envoy.overload_actions.stop_accepting_requests") &&
						strings.Contains(s, "envoy.load_shed_points.tcp_listener_accept") && strings.Contains(s, "name: possessio.l7.limit\n") && be && wf
				}
				mutant := strings.Replace(s, "envoy.overload_actions.stop_accepting_requests", "envoy.overload_actions.x", 1)
				return fmt.Sprintf("defesas presentes=%t; sem stop_accepting_requests reprova=%t", check(s), !check(mutant)), check(s) && !check(mutant)
			}},
		Case{ID: "BAT-DOS-02", Module: "l7", Attack: "slowloris, corpo lento, keep-alive ocioso e abuso de HTTP/2 (rapid reset, enxurrada de quadros de controle, janela minúscula)", Threat: "ST-295, BK-L7-11, BK-L7-12",
			Expected: "cada limite presente e no máximo o valor da regra; tirar request_headers_timeout ou o limite de rapid reset reprova",
			Run: func(t *testing.T) (string, bool) {
				s := wafRepoFile(t, "deploy/envoy/envoy.yaml")
				got, ok := l7Check(s, slow)
				pass := func(x string) bool { _, ok := l7Check(x, slow); return ok }
				m1 := l7Mutant(s, "request_headers_timeout", pass)
				m2 := l7Mutant(s, "overload.premature_reset_total_stream_count", pass)
				return fmt.Sprintf("%s; mutações reprovadas=%t,%t", got, m1, m2), ok && m1 && m2
			}},
		Case{ID: "BAT-DOS-03", Module: "l7", Attack: "segurar os poucos workers do legado com pedidos lentos numa rota cara", Threat: "ST-296, BK-L7-30, BK-L7-29",
			Expected: "teto de concorrência no legado com fila limitada e espera na fila limitada por stream_idle_timeout; estouro é 503 com Retry-After",
			Run: func(t *testing.T) (string, bool) {
				s := wafRepoFile(t, "deploy/envoy/envoy.yaml")
				r, p, ok := l7Breakers(l7Block(s, "backend-breakers"))
				idle, iok := l7Num(s, "stream_idle_timeout")
				retry := strings.Contains(s, "key: retry-after")
				return fmt.Sprintf("legado max_requests=%d max_pending=%d, stream_idle_timeout=%ds, retry-after=%t", r, p, idle, retry),
					ok && r > 0 && p > 0 && p <= r && iok && idle <= 15 && retry
			}},
		Case{ID: "BAT-DOS-04", Module: "l7", Attack: "pedidos esperando no legado lento seguram o stream ext_proc do WAF até o disjuntor do WAF abrir antes do legado", Threat: "ST-299, BK-L7-31",
			Expected: "disjuntor do WAF com max_requests ≥ 2 × (max_requests + max_pending) do legado; com o padrão do Envoy (1024) reprova",
			Run: func(t *testing.T) (string, bool) {
				s := wafRepoFile(t, "deploy/envoy/envoy.yaml")
				ok := func(s string) (string, bool) {
					br, bp, b := l7Breakers(l7Block(s, "backend-breakers"))
					wr, _, w := l7Breakers(l7Block(s, "waf-breakers"))
					return fmt.Sprintf("WAF max_requests=%d, legado %d+%d", wr, br, bp), b && w && wr >= 2*(br+bp)
				}
				got, pass := ok(s)
				mutant := strings.Replace(s, "max_requests: 2560", "max_requests: 1024", 1)
				_, mpass := ok(mutant)
				return fmt.Sprintf("%s; com 1024 reprova=%t", got, !mpass), pass && mutant != s && !mpass
			}},
	)
}
