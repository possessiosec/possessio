// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package zone

import (
	"net/url"
	"strings"
)

// DecoyHeader é o cabeçalho interno que acompanha o desvio quando a origem foi uma isca das respostas
// (possessio-decoy): "<tipo>;same=<0|1>", tipo link, comment, field ou credential; same=0 quer dizer que a isca
// voltou por outra sessão (vazou ou foi repassada). Não leva dado do cliente.
const DecoyHeader = "possessio-deceive-decoy"

// Decoy é a isca que trouxe o pedido à zona.
type Decoy struct {
	Kind string
	Same bool
}

var decoyKinds = map[string]bool{"link": true, "comment": true, "field": true, "credential": true}

// ParseDecoy lê o cabeçalho na forma exata; qualquer outra coisa é ignorada (BK-AID01).
func ParseDecoy(v string) (Decoy, bool) {
	if len(v) > 32 {
		return Decoy{}, false
	}
	kind, same, ok := strings.Cut(v, ";same=")
	if !ok || !decoyKinds[kind] || (same != "0" && same != "1") {
		return Decoy{}, false
	}
	return Decoy{Kind: kind, Same: same == "1"}, true
}

// tools é a tabela fechada de famílias de ferramenta. A zona só emite o rótulo, nunca o User-Agent (BK-AID02).
// A ordem importa: o agente declarado de um fornecedor vem antes do navegador sem tela que ele usa.
var tools = []struct{ label, needle string }{
	{"openai-agent", "chatgpt-user"}, {"openai-agent", "gptbot"}, {"openai-agent", "oai-searchbot"},
	{"anthropic-agent", "claude-user"}, {"anthropic-agent", "claudebot"}, {"anthropic-agent", "claude-searchbot"}, {"anthropic-agent", "anthropic"},
	{"perplexity-agent", "perplexity-user"}, {"perplexity-agent", "perplexitybot"},
	{"google-agent", "google-extended"}, {"google-agent", "google-agent"},
	{"headless-browser", "headlesschrome"}, {"headless-browser", "playwright"}, {"headless-browser", "puppeteer"},
	{"python-http", "python-httpx"}, {"python-http", "python-requests"}, {"python-http", "aiohttp"}, {"python-http", "python-urllib"},
	{"node-http", "node-fetch"}, {"node-http", "undici"}, {"node-http", "axios"},
	{"go-http", "go-http-client"},
	{"curl", "curl/"}, {"wget", "wget/"},
}

// aiVendors são as famílias que declaram ser agente de IA: a sessão conta como agente de LLM nas métricas.
var aiVendors = map[string]bool{"openai-agent": true, "anthropic-agent": true, "perplexity-agent": true, "google-agent": true}

func toolFamily(ua string) string {
	if len(ua) > 512 {
		ua = ua[:512]
	}
	ua = strings.ToLower(ua)
	for _, t := range tools {
		if strings.Contains(ua, t.needle) {
			return t.label
		}
	}
	return ""
}

func toolLabels() []string {
	out := make([]string, 0, len(tools))
	for _, t := range tools {
		out = append(out, t.label)
	}
	return out
}

// masks são as marcas que um harness de agente põe no lugar de um segredo antes de reenviá-lo.
var masks = []string{"***", "[redacted]", "<redacted>", "[masked]", "<masked>", "[hidden]"}

// secretMasked diz se o pedido traz um valor mascarado (BK-AID03). Só a resposta sim/não sai daqui; o texto do
// atacante não é guardado.
func secretMasked(target string, body []byte) bool {
	t := strings.ToLower(target)
	if u, err := url.QueryUnescape(t); err == nil {
		t = u
	}
	b := strings.ToLower(string(body))
	for _, m := range masks {
		if strings.Contains(t, m) || strings.Contains(b, m) {
			return true
		}
	}
	return false
}
