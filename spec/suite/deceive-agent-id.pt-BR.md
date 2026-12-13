# Dar nome ao agente de IA dentro da zona de engano

[English](deceive-agent-id.md) · **Português (Brasil)**

> Decisão [S-0060](adr/S-0060-deceive-agent-id.pt-BR.md) (proposta). Regras `BK-AID01` a `BK-AID05`, ameaças ST-820 a ST-825. Código: `go/deceive/zone/traits.go`. Estende [deceive.pt-BR.md](deceive.pt-BR.md); nada muda em como ou quando um pedido é desviado.

## 1. Por quê

Atacantes usam agentes de IA que leem o que a aplicação devolve e agem em cima disso. Dentro da zona de engano a suíte separa agente de LLM de automação comum pelo caminho só para leitores (BK-V32). O time de segurança também quer saber **que tipo de ferramenta** está do outro lado e **como a sessão chegou** (qual isca das respostas a trouxe), para ajustar o engano e informar o SOC, sem guardar o que o atacante digitou e sem isca nova.

## 2. O que a zona registra

Cada linha de indicador da zona pode ganhar quatro campos opcionais. Linhas sem eles ficam exatamente como eram.

| Campo | Origem | Valores |
|---|---|---|
| `tool` | `User-Agent` comparado com uma tabela fechada | `openai-agent`, `anthropic-agent`, `perplexity-agent`, `google-agent`, `headless-browser`, `python-http`, `node-http`, `go-http`, `curl`, `wget`; nunca o cabeçalho em si |
| `secretMask` | alvo e corpo do pedido | `true` quando um valor vem mascarado como os harnesses de agente fazem antes de reenviar um segredo (`***`, `[REDACTED]`, `<redacted>`, `[MASKED]`, `[hidden]`) |
| `decoy`, `decoySame` | cabeçalho interno `possessio-deceive-decoy` enviado com o desvio | `link`, `comment`, `field` ou `credential`; `decoySame=false` quando a isca voltou por outra sessão (vazou ou foi repassada) |

Um `tool` de fornecedor de IA marca a sessão como agente de LLM nas métricas da zona, a mesma classe que o caminho só para leitores marca.

## 3. Regras

| Regra | Texto |
|---|---|
| BK-AID01 | `possessio-deceive-decoy` só é lido na forma exata `<tipo>;same=<0\|1>`, com tipo da lista fechada e no máximo 32 bytes; qualquer outra coisa é ignorada. O cabeçalho não leva dado do cliente. |
| BK-AID02 | A zona só emite um rótulo da tabela fechada de ferramentas, nunca o `User-Agent` nem outro texto escolhido pelo atacante. Rótulo de fornecedor de IA marca a sessão como agente de LLM; nada mais muda na resposta. |
| BK-AID03 | O corpo do pedido é lido até o teto de corpo da zona só para responder "há valor mascarado"; a zona guarda o sim/não, não o texto. O cofre de evidências guarda a cópia dele como antes (BK-EV01). |
| BK-AID04 | Os campos novos do indicador só aparecem quando presentes; linhas de indicador, métricas e a máquina de fases continuam iguais. |
| BK-AID05 | Nenhuma isca nova, nenhuma instrução ao agente e nenhum caminho de saída novo: a zona segue isolada (BK-V12, BK-V32, `TestIsolation`). |

## 4. Limites

- O `User-Agent` é escolha do atacante. Rótulo ausente ou forjado só perde informação; o rótulo nunca dá nem tira nada fora da zona.
- `secretMask` é indício, não prova: uma pessoa também digita `***`.
- O cabeçalho da isca é produzido pelo módulo de iscas nas respostas (`possessio-decoy`); até ele entrar, os campos `decoy` simplesmente não aparecem.

## 5. Ameaças

| ID | TB | STRIDE | Ameaça | Mitigação | Regras | P×I | Risco |
|---|---|---|---|---|---|---|---|
| ST-820 | TB1 | T | Atacante manda `possessio-deceive-decoy` forjado para envenenar a estatística das iscas | Cabeçalho só vale vindo do salto interno do gate (a zona só é alcançável pelo gate); forma exata e lista fechada | BK-AID01 | 2×2 | Baixo |
| ST-821 | TB1 | T, I | Atacante põe marcação ou injeção de log no `User-Agent` para chegar à console do SOC pelos indicadores | Só um rótulo da tabela fechada é emitido | BK-AID02 | 3×2 | Médio |
| ST-822 | TB1 | I | Segredos ou dados pessoais enviados pelo atacante vão parar nos indicadores | Só o sim/não da máscara sai da zona; o corpo nunca é guardado por este módulo | BK-AID03 | 2×3 | Médio |
| ST-823 | TB1 | S | `User-Agent` forjado de fornecedor de IA faz automação comum parecer agente de LLM | Efeito limitado à classe da métrica dentro da zona; nenhuma decisão de acesso depende disso | BK-AID02 | 3×1 | Baixo |
| ST-824 | TB3 | D | Os campos novos quebram um leitor do SIEM que espera a linha antiga | Campos só quando presentes; linhas antigas idênticas byte a byte (teste) | BK-AID04 | 2×2 | Baixo |
| ST-825 | TB1 | E | Identificar o agente tenta uma mudança futura a respondê-lo com instruções | Regras de conteúdo BK-V32 e BK-AID05 inalteradas; teste de isolamento | BK-AID05 | 1×4 | Baixo |
