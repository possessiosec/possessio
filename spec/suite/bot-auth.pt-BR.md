# Agentes de IA assinados (Web Bot Auth)

[English](bot-auth.md) · **Português (Brasil)**

> Decisão [S-0058](adr/S-0058-signed-agents.pt-BR.md) (proposta). Regras `BK-WBA01` a `BK-WBA10`, ameaças ST-800 a ST-809. Código: `go/botauth`, `go/botauth/fetch`, `go/gate/agents.go`, `go/cmd/possessio-agents`.

## 1. Por quê

Agentes de IA que navegam e chamam APIs em nome de pessoas são um terceiro tipo de cliente, ao lado do aparelho (prova de posse) e do navegador da aplicação legada. A maioria só diz quem é no `User-Agent`, que qualquer um copia. O rascunho Web Bot Auth da IETF (`draft-ietf-webbotauth-httpsig-protocol`) permite ao dono do agente assinar cada pedido com HTTP Message Signatures (RFC 9421) e publicar as chaves públicas em `/.well-known/http-message-signatures-directory`. Grandes provedores de borda já conferem essas assinaturas.

O gate usa a assinatura só para **dar nome** ao agente, ou para **deixá-lo de fora** das rotas que o operador listar. Agente conferido nunca ganha passagem que o núcleo recusou e nunca substitui a prova de posse do aparelho. Com o bloco desligado, que é o padrão, nada muda para celular, navegador ou aplicação legada.

## 2. O que o gate confere

O pedido traz assinatura de agente quando o `Signature-Input` tem um membro com `tag="web-bot-auth"`. Outras assinaturas (a assinatura transparente do navegador, S-0046) seguem o caminho delas e a conferência de agente responde `absent`.

| Item | Exigência |
|---|---|
| Parâmetros | `created`, `expires`, `keyid` (impressão da JWK, RFC 7638 / RFC 8037 A.3), `tag="web-bot-auth"`; `alg` opcional e, se vier, igual ao da chave |
| Componentes cobertos | só `@authority`, `@method`, `@path`, `@query`, `@target-uri` e `"signature-agent";key="<rótulo>"`; `@authority` (ou `@target-uri`) e o agente do rótulo são obrigatórios |
| `Signature-Agent` | forma de dicionário (`sig1="https://agente.example.com"`) ou, com uma só assinatura de agente, a string simples antiga |
| Tempo | `created` com no máximo `maxAgeSeconds` (10 a 300, padrão 300) mais 30 s de folga, não no futuro, `expires` não vencido |
| Chave | buscada pelo par (endereço do agente, impressão) no arquivo local do diretório; Ed25519 ou ECDSA P-256 |
| Reuso | a mesma assinatura vale uma vez dentro da janela (cache de reuso compartilhado do gate) |

Resultado: `verified` (com o endereço do agente), `invalid` (com motivo: `MALFORMED`, `AMBIGUOUS`, `AGENT_MISSING`, `AGENT_UNKNOWN`, `KEY_UNKNOWN`, `KEY_NOT_CURRENT`, `COMPONENTS`, `TIME`, `ALG`, `SIGNATURE`, `REPLAY`, `UNAVAILABLE`) ou `absent`.

## 3. Configuração

```json
"agents": {
  "mode": "observe",
  "directory": "/etc/possessio/agents.json",
  "refuseRoutes": ["checkout"],
  "maxAgeSeconds": 300
}
```

- `off` (padrão, também sem o bloco): nada é conferido.
- `observe`: a decisão e o log de decisão ganham `agent_status`, `agent` e `agent_reason`; a decisão não muda.
- `enforce`: como `observe`, e nas rotas de `refuseRoutes` o agente (conferido ou não) recebe `403 agent.REFUSED`.

`mode` e `refuseRoutes` mudam na recarga; ligar o bloco que estava desligado, ou trocar `directory` ou `maxAgeSeconds`, exige reiniciar (`config.MODULE_MISSING` / `config.RESTART_REQUIRED`).

O arquivo do diretório é montado fora do gate por `possessio-agents fetch --agents <lista> --out <arquivo>`, a partir da lista de endereços de agentes aprovados, um por linha. O gate relê o arquivo a cada minuto e fica com o último bom quando o novo é inválido.

```json
{"agents":[{"url":"https://agente.example.com","keys":[{"kty":"OKP","crv":"Ed25519","x":"..."}]}]}
```

## 4. Regras

| Regra | Texto |
|---|---|
| BK-WBA01 | O bloco `agents` vem desligado. `observe` só marca a decisão e o log. `enforce` só acrescenta uma recusa (`403 agent.REFUSED`) nas rotas listadas. A conferência de agente nunca transforma recusa do núcleo em passagem, e roda depois do núcleo e das extensões. |
| BK-WBA02 | Só assinaturas com `tag="web-bot-auth"` são de agente. Duas delas no mesmo pedido é `invalid AMBIGUOUS`. Assinatura com outra tag fica com o módulo dela. |
| BK-WBA03 | `created`, `expires` e `keyid` são obrigatórios. Os componentes cobertos vêm da lista fechada da seção 2; outro componente, componente repetido, ou falta de `@authority`/`@target-uri` ou do `Signature-Agent` do rótulo é `invalid COMPONENTS`. |
| BK-WBA04 | A idade da assinatura tem teto de `maxAgeSeconds` (no máximo 300) mais folga de no máximo 60 s; `created` no futuro ou `expires` vencido é `invalid TIME`. |
| BK-WBA05 | Chave é buscada pelo par (endereço normalizado do agente, impressão), nunca só pela impressão. O diretório aceita só endereço `https` sem usuário, query ou fragmento, chave pública Ed25519 e P-256, `kid` igual à impressão, no máximo 16 chaves por agente e 1000 agentes; chave privada (`d`) ou qualquer entrada malformada recusa o arquivo inteiro. Chave fora de `nbf`/`exp` é `invalid KEY_NOT_CURRENT`. |
| BK-WBA06 | A mesma assinatura vale uma vez dentro da janela; a chave de reuso é a forma canônica (low-S), então assinatura ECDSA com `s` trocado por `n−s` conta como a mesma. Cache de reuso que não responde dá `invalid UNAVAILABLE` (falha fechada). |
| BK-WBA07 | O gate nunca busca chave pela rede. `possessio-agents fetch` busca só os endereços aprovados, só por HTTPS, sem redirecionamento, só para IP público (conferido na conexão), no máximo 64 KiB por agente e 10 s; qualquer falha mantém o arquivo anterior. O gate relê o arquivo e fica com o último bom. |
| BK-WBA08 | Cada cabeçalho de assinatura tem teto de 8 KiB; qualquer coisa malformada é `invalid MALFORMED`; a conferência nunca entra em pânico (fuzz: `FuzzCheck`, `FuzzParseDirectory`). |
| BK-WBA09 | O log de decisão ganha `agent_status`, `agent` e `agent_reason` só quando há assinatura de agente; as linhas sem ela ficam como eram. O endereço do agente é o endereço público do dono do agente, nunca uma pessoa. |
| BK-WBA10 | Agente conferido é um nome, não uma credencial: não cumpre `dpop`, `mtls`, `browser-sig` nem outra exigência de rota, e não afrouxa limite nenhum. |

## 5. Limites

- Agente que não assina fica `absent`; a conferência não acha robô que se esconde. Isso continua com o desafio anti-robô, a pontuação de risco e o sinal de caminho.
- O rascunho ainda muda (versão 01). O gate segue o formato atual e aceita a string simples antiga do `Signature-Agent` por uma versão.
- O diretório de chaves assinado do rascunho (a própria resposta do diretório assinada) ainda não é conferido; a confiança vem da lista aprovada pelo operador e do HTTPS conferido contra as CAs do sistema; não há fixação de certificado nem de chave do host do agente.

## 6. Ameaças

| ID | TB | STRIDE | Ameaça | Mitigação | Regras | P×I | Risco |
|---|---|---|---|---|---|---|---|
| ST-800 | TB1 | S | Robô se diz agente conhecido copiando o `User-Agent` ou o `Signature-Agent` | O nome só vale com assinatura que confere com a chave daquele agente | BK-WBA03, BK-WBA05 | 4×2 | Médio |
| ST-801 | TB1 | S | Pedido de agente capturado é repetido para passar como o agente | A mesma assinatura vale uma vez; janela de no máximo 5 min | BK-WBA04, BK-WBA06 | 3×2 | Médio |
| ST-802 | TB1 | S, T | Assinatura feita para outro site é repetida contra a aplicação protegida | `@authority` (ou `@target-uri`) precisa estar coberto e é comparado com o pedido | BK-WBA03 | 3×2 | Médio |
| ST-803 | TB1, TB3 | S | Atacante serve chaves para o endereço de um agente conhecido (redirecionamento, chave de outro agente) | Busca pelo par (endereço, impressão); busca sem redirecionamento e só por HTTPS; lista aprovada | BK-WBA05, BK-WBA07 | 2×3 | Médio |
| ST-804 | TB3 | I | A busca de chaves é usada para alcançar a rede interna (SSRF) | Busca fora do gate, só IP público conferido na conexão, sem redirecionamento, teto de tamanho e tempo | BK-WBA07 | 2×4 | Médio |
| ST-805 | TB1 | D | Cabeçalhos de assinatura enormes ou malformados esgotam o gate | Teto de 8 KiB por cabeçalho, leitor estrito, fuzz | BK-WBA08 | 3×2 | Médio |
| ST-806 | TB1 | E | Agente conferido é tratado como confiável e passa pela prova de posse | A conferência só nomeia ou recusa; nunca cumpre exigência de rota | BK-WBA01, BK-WBA10 | 2×5 | Alto |
| ST-807 | TB1 | S, T | Assinatura do navegador e de agente são misturadas para um módulo aceitar o que o outro assinou | A tag separa as duas; duas assinaturas de agente é ambíguo | BK-WBA02 | 2×3 | Médio |
| ST-808 | TB1 | E | Agente recusado tira a assinatura para passar por `refuseRoutes` | Esperado: a rota passa a ver um cliente comum, com todo o resto ligado; limite documentado | BK-WBA01 | 4×1 | Baixo |
| ST-809 | TB3 | D | O cache de reuso ou o arquivo do diretório falham | Cache fora = inválido; diretório inválido mantém o último bom; inválido na partida impede o gate de subir | BK-WBA06, BK-WBA07 | 2×2 | Baixo |
