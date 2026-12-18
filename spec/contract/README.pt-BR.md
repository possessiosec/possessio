# Contrato do validador

[English](README.md) · **Português (Brasil)** · [Español](README.es.md) · [简体中文](README.zh-Hans.md)

`validator-cases.json` fixa o comportamento esperado de qualquer implementação do lado servidor:
o validador de proof DPoP (§6 de [`../README.pt-BR.md`](../README.pt-BR.md)), a regra anti-downgrade (BK-S1) e o
vínculo ao aparelho (BK-S5). Uma implementação está conforme quando passa em todos os casos, com
o mesmo motivo de recusa.

Os proofs são assinados por `tools/contract/generate.ts` (WebCrypto), com o relógio fixado em
`config.now`. Regenere com `bun tools/contract/generate.ts`; nunca edite o JSON à mão.

## Tipos de caso

| `kind` | Entrada | Resultado aceito (`value`) |
|---|---|---|
| `validator` | `config` (`now`, `maxAge`, `skew`, `requireNonce`, `nonces` válidos) e `steps[].request` (`dpop` = todos os valores do cabeçalho, `method`, `htu` público, `accessToken`, `expectedJkt`) | `jkt` |
| `binding` | `input` (`cnf`, `scheme`, `proofJkt`, `presentedX5t`) | `BEARER`, `DPOP`, `MTLS` ou `DPOP_AND_MTLS` |
| `device` | `input` (`device` ou `null`, `subject`, `proofJkt`, `presentedX5t`) | `deviceId` |

Os passos de um caso `validator` compartilham o mesmo validador (o mesmo cache de replay); cada caso
começa com estado limpo. Recusas usam os nomes de motivo da spec: `MISSING`, `MULTIPLE`, `MALFORMED`,
`TYP`, `ALG`, `JWK`, `SIGNATURE`, `HTM`, `HTU`, `IAT`, `NONCE`, `JTI`, `ATH`, `JKT_MISMATCH`;
`DOWNGRADE`, `MISSING_PROOF`, `MISSING_CERTIFICATE`, `CERTIFICATE_MISMATCH`; `UNKNOWN_DEVICE`, `REVOKED`,
`USER_MISMATCH`, `KEY_NOT_REGISTERED`.

## Como rodar

**JVM** (por exemplo, um plugin de gateway na JVM): implemente `dev.possessio.server.contract.Adapter`
em cima do seu código e chame `ContractSuite.run(json, adapter)`; `report.failures()` precisa vir vazio.
`PossessioAdapter` é a referência.

**Qualquer linguagem**: escreva um adaptador de linha de comando que leia um caso JSON por linha no
stdin e responda uma linha por caso no stdout:

```json
{"id":"replay","outcomes":[{"ok":true,"value":"<jkt>","reason":null},{"ok":false,"value":null,"reason":"JTI"}]}
```

e rode o runner neutro:

```bash
bun tools/contract/run.ts -- <comando do adaptador>
# referência, a própria Possessio:
bun tools/contract/run.ts -- java -cp java/server/build/libs/possessio-server.jar dev.possessio.server.contract.ContractAdapterMain
# só um tipo de caso:
CONTRACT_KINDS=validator bun tools/contract/run.ts -- <comando>
```

O runner sai com 0 quando tudo confere, 1 quando há divergência (listada caso a caso) e 2 quando o
adaptador falha.

## Casos do re-onboarding (`reonboard-cases.json`)

`reonboard-cases.json` fixa o re-onboarding com passkey e a postura `paranoia` ([reonboard.pt-BR.md](../suite/reonboard.pt-BR.md) §8, OT-01..OT-46). Cada caso é um roteiro declarativo; o runner de cada implementação faz o papel do navegador, do autenticador, da aplicação legada, do diretório e do relay. Gerado por `bun tools/contract/generate-reonboard.ts`; o runner Go é `go/reonboard/contract_test.go`.

## Casos do gate (`gate-cases.json`)

`gate-cases.json` fixa o comportamento do `possessio-gate` e de toda integração que decide no lugar dele
(BK-X30): modos, anti-downgrade, falha fechada, remoção de cabeçalhos de identidade, identidade de certificado
vinda da borda, vínculo ao aparelho, carga da configuração e o verificador do `Possessio-Context` no backend.
Gerado por `bun tools/contract/generate-gate.ts`, com tokens, proofs e asserções assinados por WebCrypto em `fixture.now`.

| `kind` | Entrada | Esperado |
|---|---|---|
| `gate` | `config` (um `possessio-gate.json`, com `token.jwks` embutido), `fixture` (`now`, `assertionKey` JWK privado com `kid`, `devices` no cadastro, dependências `down`: `replay`, `registry`, `jwks`) e `steps[].request` (id do `caller` ou `null`, `method`, `path` cru, `authority`, `headers` com todos os valores; `devices` opcional que substitui o cadastro a partir daquele passo) | `decision` (`allow`, `monitor-allow`, `deny`, `challenge`), `status`, `reason`, `mode`, `route` opcional, `context` (claims do `Possessio-Context` enviado ao backend; `null` quer dizer claim ausente), `remove` (nomes que precisam estar na lista de remoção), `set` (cabeçalhos para o backend além de `possessio-context`), `responseHeaders` |
| `gate-config` | `config` e `fixture.now` | `ok`, ou `reason` (`config.*`) quando o gate precisa recusar a carga |
| `context` | `config` (`now`, `skew`, `issuer`, `audience`, `jwks`) e `steps[].request` (`headers` = todos os valores de `Possessio-Context`, `method`, `htu` público) | `sub`, ou `reason`: `MISSING`, `MULTIPLE`, `MALFORMED`, `TYP`, `ALG`, `UNKNOWN_KEY`, `SIGNATURE`, `ISSUER`, `AUDIENCE`, `LIFETIME`, `EXPIRED`, `NOT_YET_VALID`, `HTM`, `HTU`, `JTI` |

A comparação é por subconjunto: `context`, `remove`, `set` e `responseHeaders` listam o que precisa estar lá, e
nomes de cabeçalho comparam sem caixa. Sem `expect.reason`, o motivo não é comparado. Os passos de um caso
compartilham um gate (o mesmo cache de replay); cada caso começa limpo. O motivo do gate é a **primeira** falha
na ordem do BK-E21 (`route.*`, `proof.*`, `token.*`, `cert.*`, `binding.*`, `device.*`, depois os módulos), igual
em todo modo, então o `monitor` registra o motivo que o `enforce` daria (BK-X2). Falha de dependência é
`unavailable.*` com 503.

O arquivo tem 131 casos: 92 `gate`, 18 `gate-config` e 21 `context`. Motivos que vale conhecer antes de escrever um
adaptador: `route.PATH_AMBIGUOUS` recusa o caminho que o backend leria diferente (escape inválido, escape de
caractere não reservado como `%61`, segmentos de ponto; ST-115), e as rotas casam sem caixa e sem a barra final;
`device.NO_SUBJECT` recusa token verificado sem `sub` em rota de aparelho (ST-116). `token.FOREIGN_SUBJECT` recusa, em todo modo, o pedido cujo token do `Authorization` vem junto do token de outro
usuário fora do `Authorization` (cookie, outro cabeçalho, corpo), tenha ele aparelho cadastrado ou não. A carga recusa
`config.MODE_SET_AT` (`setAt` no futuro do relógio do gate, para os 30 dias contarem da carga),
`config.MODULE_MISSING` (rota exige `dbsc` ou step-up e nenhum módulo foi registrado) e `config.ROUTE_AMBIGUOUS`
(duas rotas da mesma origem nos mesmos caminhos), além dos outros códigos `config.*`. O gate escolhe a rota primeiro pelo
host: um host que alguma rota declara como origem usa só as próprias rotas (a rota padrão quando nenhuma casa), então
duas aplicações em hosts diferentes podem dividir um caminho; um host não declarado mantém a escolha pelo caminho. O gate (`go/gate`) passa nos 128.

## Casos do sync do plano de controle (`control-plane-sync-cases.json`)

`control-plane-sync-cases.json` fixa o `Verify(bundle, estado, piso, agora)` de [control-plane-sync.pt-BR.md §5](../suite/control-plane-sync.pt-BR.md#5-verificação): o piso (raiz fixada, segundo signatário local, teto da tolerância), a organização tirada do certificado do gate, um estado inicial (a configuração local como versão 0) e 86 casos com o envelope do bundle e a `decision` esperada (`apply`, `unchanged`, `refuse`), o `reason` e, quando importa, o `loosening`. Um caso pode trazer `state` ou `now` próprios. As chaves são de exemplo, só para o contrato. Regenere com `bun tools/contract/generate-sync.ts`; as assinaturas ES256 mudam a cada geração (`k` aleatório), as decisões não. O `go/cpsync` (`go test ./cpsync`) e o `java/cli` (`SyncContractTest`) rodam todos os casos.

## Casos cujo resultado esperado vem do modelo formal

Dois arquivos não são escritos à mão nem decididos pelo gerador. O gerador monta pedidos de verdade junto com os fatos que ele conhece por construção, o modelo em Lean decide (`lake exe oracle`, [`formal/Oracle.lean`](../../formal/Oracle.lean)) e a resposta vira o resultado esperado. O [`formal/check.ts`](../../formal/check.ts) falha quando os arquivos versionados não são o que o modelo decide hoje.

- `validator-order-cases.json` (118 casos, `bun tools/contract/generate-order.ts`): cada falha do validador sozinha e cada par de falhas ao mesmo tempo (`typ`, `alg`, `jwk`, assinatura, `htm`, `htu`, `iat`, nonce, `jti`, `ath`, `jkt` esperado, replay). Com duas falhas no mesmo proof, o motivo devolvido mostra qual checagem roda primeiro, então o modelo e as implementações têm de concordar na ordem. Mesmo formato de `validator-cases.json`; rode com `bun tools/contract/run.ts --cases spec/contract/validator-order-cases.json -- <adaptador>`. Os fatos ficam em `validator-order-facts.json`.
- `gate-device-matrix-cases.json` (282 casos, escritos por `bun tools/contract/generate-gate.ts`): numa rota `dpop+device`, toda combinação de modo, cadastro no ar ou fora, token com ou sem `sub` e `cnf`, usuário com ou sem aparelho, e proof ausente ou feito com uma chave que o cadastro não conhece, conhece como inativa, conhece como de outro usuário ou conhece como deste usuário. Cada caso tem `config`, `fixture`, um `request` e `expect.verdict` (`allow`, `deny` ou `unavailable`); uma implementação passa quando repassa exatamente os casos `allow` e responde 503 exatamente nos `unavailable`. Os fatos ficam em `gate-device-matrix-facts.json`.
