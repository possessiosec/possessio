// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package support

import (
	"fmt"
	"strings"
	"time"
)

// guide writes LEIA-ME.md: what the package holds and how to read it, first
// in Portuguese, then in English, with a prompt ready to paste into an AI.
func guide(m Manifest, s Summary) string {
	var b strings.Builder
	w := func(format string, a ...any) { fmt.Fprintf(&b, format, a...) }
	w("# Pacote de suporte do Possessio\n\n")
	w("Gerado em %s (fuso %s) · período de %s a %s (UTC) · versão da suíte %s\n\n",
		m.GeneratedAt.In(loc(m.TimeZone)).Format("2006-01-02 15:04"), m.TimeZone, m.PeriodStart.Format(time.RFC3339), m.PeriodEnd.Format(time.RFC3339), orUnknown(m.Version))
	w("## Para que serve\n\nEste pacote reúne os principais logs da aplicação protegida e do Possessio para descobrir, com apoio de uma IA ou de uma pessoa do suporte:\n\n")
	w("1. **onde o fluxo travou** (borda, WAF, gate, salto até a aplicação ou a própria aplicação);\n2. **o que precisa ser liberado** (qual rota, regra ou cliente, e com que exceção estreita);\n3. **qual processo de negócio está sendo barrado** (rota, método e motivo da recusa).\n\n")
	w("Segredos foram **removidos** (não dá para recuperar) e dados pessoais viraram **pseudônimos** que só valem dentro deste pacote. Endereços privados dos servidores foram mantidos.\n\n")
	w("## Ordem de leitura\n\n")
	w("1. `resumo.json` → `hints`: pistas já calculadas, das mais fortes para as mais fracas. São ponteiros para evidência, não veredito.\n")
	w("2. `resumo.json` → `gate.blocked_patterns`: recusas do gate agrupadas por rota, método, modo e motivo, com exemplos de `request_id`.\n")
	w("3. Siga um `request_id` pelos logs: a borda (`logs/borda-recusas.log`, campo `rid`), o WAF (`transaction_id`) e o gate (`rid`) usam o mesmo identificador do pedido.\n")
	w("4. `logs/conteineres/` e `logs/aplicacao/`: saída dos componentes e da aplicação no período (erros, quedas, tempo esgotado).\n")
	w("5. `config/`: configuração em vigor (rotas protegidas, modo de cada rota, aplicações, bloqueio de atacantes), com segredos removidos.\n")
	w("6. `manifest.json`: o que entrou, o que faltou e por quê, tamanhos, cortes e contagem do que foi removido.\n\n")
	w("## Caminho de um pedido\n\n")
	w("Cliente → (serviço na frente, opcional) → **borda** (Envoy: TLS, limites de tamanho e de ritmo, recusa 403/413) → **WAF** (regras OWASP, modo observação ou bloqueio) → **gate** (prova de posse do aparelho, assinatura, vínculo do token, modo por rota: off, monitor ou enforce) → **salto** (confere a assinatura do gate antes de entregar) → **aplicação**.\n\n")
	w("- `decision=deny` no gate: o pedido foi recusado. `monitor_allow`: passou só porque a rota está em observação; em bloqueio ele seria recusado.\n")
	w("- Respostas 5xx do gate costumam ser dependência fora do ar (cadastro, Redis, banco, chave): o gate falha fechado de propósito.\n")
	w("- Na borda, `by=` diz quem recusou (WAF, autorização externa, limite de tamanho).\n\n")
	w("## Regras para propor uma liberação\n\n")
	w("- Proponha sempre a exceção **mais estreita**: uma regra do WAF num caminho, uma rota em observação com dono e prazo, um cliente específico. Nunca desligar a proteção inteira.\n")
	w("- Toda mudança é preparada na console e **aplicada por um administrador**; afrouxar proteção exige a segunda assinatura.\n")
	w("- Se a evidência não fecha, diga o que falta (um log, um período maior, um `request_id` de exemplo) em vez de chutar.\n\n")
	if len(s.Hints) > 0 {
		w("## Pistas deste pacote\n\n")
		for i, h := range s.Hints {
			if i >= 15 {
				w("- … e mais %d em `resumo.json`.\n", len(s.Hints)-15)
				break
			}
			w("- [%s] %s\n", h.Severity, h.Text)
		}
		w("\n")
	}
	w("## Arquivos\n\n| Arquivo | O que é | Situação |\n| --- | --- | --- |\n")
	for _, f := range m.Files {
		st := fmt.Sprintf("%d linhas", f.Lines)
		switch {
		case f.Missing != "":
			st = "ausente: " + f.Missing
		case f.Lines == 0:
			st = fmt.Sprintf("%d bytes", f.Bytes)
		}
		if f.Truncated {
			st += ", cortado no limite (linhas mais antigas fora)"
		}
		w("| `%s` | %s | %s |\n", f.Name, cell(f.About), st)
	}
	w("\n## Pergunta pronta para colar numa IA\n\n```text\n")
	w("Você recebeu o pacote de suporte do Possessio (proteção de aplicações). Leia primeiro LEIA-ME.md e resumo.json, depois os logs.\n")
	w("Responda em português, com evidência (arquivo e linha ou request_id) para cada afirmação:\n")
	w("1. Onde o fluxo está travando (borda, WAF, gate, salto ou aplicação) e desde quando.\n")
	w("2. Qual processo de negócio está sendo barrado (rota, método, motivo) e quantos pedidos foram afetados.\n")
	w("3. O que precisa ser liberado, como a exceção mais estreita possível, para um administrador aprovar na console.\n")
	w("4. O que pode ser ataque de verdade e não deve ser liberado.\n")
	w("5. O que falta no pacote para ter certeza.\n")
	w("Valores como ip4-..., email-..., pessoa-... e id-... são pseudônimos; [REMOVIDO:...] é segredo retirado.\n```\n\n")
	w("---\n\n# Possessio support package (English)\n\n")
	w("Main logs of the protected application and of Possessio for %s to %s (UTC), suite version %s. Purpose: find where a flow is stuck, what needs to be released (as the narrowest exception an admin approves) and which business process is being refused.\n\n",
		m.PeriodStart.Format(time.RFC3339), m.PeriodEnd.Format(time.RFC3339), orUnknown(m.Version))
	w("Read `resumo.json` first (`hints`, then `gate.blocked_patterns`), follow a `request_id` through the edge (`rid`), the WAF (`transaction_id`) and the gate (`rid`), then the container and application output and `config/`. `manifest.json` lists every file, what is missing and why, cuts and redaction counts.\n\n")
	w("Request path: client → optional provider in front → edge (Envoy) → WAF → gate (device possession, signatures, per-route mode off/monitor/enforce) → relay → application. `deny` means refused; `monitor_allow` means it passed only because the route is in monitor mode. Gate 5xx usually means a dependency is down and the gate fails closed.\n\n")
	w("Secrets were removed and cannot be recovered; personal data are pseudonyms valid only inside this package (ip4-…, email-…, pessoa-…, id-…); private server addresses were kept. Every change is prepared in the console and applied by an admin; loosening a protection needs the second signature.\n")
	return b.String()
}

func loc(name string) *time.Location {
	if l, err := time.LoadLocation(name); err == nil {
		return l
	}
	return time.UTC
}

func orUnknown(v string) string {
	if v == "" {
		return "desconhecida"
	}
	return v
}

func cell(s string) string { return strings.ReplaceAll(s, "|", "/") }
