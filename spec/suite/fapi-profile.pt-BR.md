# Perfil de servidor de recursos de nível financeiro (`BK-FP`)

[English](fapi-profile.md) · **Português (Brasil)**

Decisão: [S-0063](adr/S-0063-fapi-profile.pt-BR.md). Código: `go/gate/conformance.go`, `go/server/token.go`. Testes:
`go/gate/conformance_test.go`, `go/server/token_algs_test.go` e as cláusulas `FAPI*` de
[`spec/conformance/clauses.json`](../conformance/clauses.json), conferidas por `go/conformance/fapi_test.go`.

## 1. Por quê

Os bancos no Brasil respondem ao perfil de segurança do Open Finance Brasil (FAPI-BR), e o FAPI 2.0 é o perfil para
onde as APIs financeiras de fora convergem. Os dois são escritos para o servidor de autorização, o cliente e o
servidor de recursos. O gate fica na frente de uma aplicação que não pode ser alterada, então faz o papel do servidor
de recursos: é nele que o token é aceito ou recusado. Este perfil transforma essas regras numa chave do
`possessio-gate.json`, em vez de uma lista que cada implantação tem de montar de novo.

Versões conferidas em 2026-12-10: FAPI 2.0 Security Profile, Final, publicado em 2025-02-22; FAPI 2.0 Message
Signing, Final, 2025-09-25; Open Finance Brasil FAPI-BR v2.2.1, publicado em 2026-07-07 (para o servidor de recursos
ele ainda se apoia no FAPI 1.0 Advanced).

## 2. Regras

| ID | Regra |
| --- | --- |
| BK-FP01 | `conformance.profile` é `fapi2-sp` ou `ofb-fapi-br`; `conformance.paths` lista caminhos exatos ou prefixos `/**`. O escopo é por caminho, não por rota: um bundle do sync que troque as rotas não tira um caminho do perfil. `conformance.origin` (opcional) limita o perfil a um host, com a regra de host da escolha de rota: outro host que uma rota declara, no mesmo caminho, fica fora do perfil; host que nenhuma rota declara, ou nenhum, fica dentro. Sem `origin`, o perfil vale em todo host. `origin` que nenhuma rota declara recusa o arquivo (`CONFORMANCE_ORIGIN`). |
| BK-FP02 | `token.algs` é a lista branca de algoritmos do access token (RFC 8725 §3.1), entre `RS256`, `PS256`, `ES256` e `EdDSA` (Ed25519). Padrão `RS256`, `ES256`. `none`, algoritmos de MAC e nomes desconhecidos recusam o arquivo. Um JWK com `alg` só confere aquele algoritmo. Chave RSA abaixo de 2048 bits não é carregada. |
| BK-FP03 | Exigências de rota `mtls` (token preso ao certificado do cliente, RFC 8705 §3, sem DPoP) e `dpop-or-mtls` (qualquer um dos dois vínculos; pedido com cabeçalho ou esquema DPoP segue o caminho DPoP). Token ao portador é recusado nas duas. `mtls` pede o certificado à borda; `dpop-or-mtls` aceita quando ele vem. |
| BK-FP04 | Dentro de um caminho do perfil, a exigência da rota tem de prender o token ao remetente: `fapi2-sp` aceita `dpop`, `dpop+device`, `dpop+device+mtls`, `mtls`, `dpop-or-mtls`; `ofb-fapi-br` aceita `mtls`, `dpop+device+mtls`. Rota que cai dentro de um caminho do perfil com outra exigência, ou em `monitor` ou `off`, recusa o arquivo (`config.CONFORMANCE_REQUIRE`, `config.CONFORMANCE_MODE`) e o bundle. Rota mais larga (a padrão `/**`, por exemplo) que sirva caminho do perfil com outra exigência recusa o pedido com 403 `fapi.ROUTE_REQUIRE`. |
| BK-FP05 | Caminho do perfil é sempre `enforce`: o modo da rota que o serve é ignorado. |
| BK-FP06 | `token.algs` tem de ter ao menos um algoritmo do perfil (`fapi2-sp`: `PS256`, `ES256`, `EdDSA`; `ofb-fapi-br`: `PS256`), ou o arquivo é recusado. Num caminho do perfil, token assinado com outro algoritmo é recusado com 401 `token.ALG_PROFILE`. |
| BK-FP07 | `ofb-fapi-br`: o token traz `iat` e `exp` e vive no máximo 900 segundos (FAPI-BR §5.1 item 11); senão, 401 `token.LIFETIME_PROFILE`. |
| BK-FP08 | `x-fapi-interaction-id`: um UUID (RFC 9562), no máximo um. Mal formado ou repetido é recusado com 400 `fapi.INTERACTION_ID_INVALID`. No `ofb-fapi-br`, ausente é recusado com 400 `fapi.INTERACTION_ID_MISSING`; no `fapi2-sp`, o gate cria um. O valor segue ao backend e volta na resposta, recusada ou não. |
| BK-FP09 | O resto, num caminho do perfil, é o comportamento comum do gate: token só no `Authorization` (nunca na query, FAPI 2.0 §5.3.4 item 2), validade e assinatura conferidas, prova DPoP e certificado conferidos como em qualquer rota. |

## 3. O que o gate não cobre

- Regras do servidor de autorização (PAR, PKCE, autenticação do cliente, JAR, JARM, vida do token na emissão). São
  do provedor de identidade.
- A revogação de um access token JWT antes de vencer (FAPI 2.0 §5.3.4 item 3) fica coberta quando o gate recebe os
  sinais do provedor de identidade (OpenID SSF com CAEP e RISC, [ssf-signals.pt-BR.md](ssf-signals.pt-BR.md)). Sem o
  receptor, o token continua preso ao remetente e, no FAPI-BR, vive no máximo 900 s.
- Se o escopo cobre o recurso (§5.3.4 item 4). A aplicação recebe as claims conferidas na asserção assinada. Próximo
  passo: exigência de escopo por rota, para aplicação que não confere escopo.
- Versões de TLS e suítes de cifra (§5.2): quem termina o TLS é a borda.
- FAPI 2.0 Message Signing: o texto final trata de JAR, JARM, introspecção assinada e ID token, tudo entre o cliente e
  o servidor de autorização. Nada ali é para o servidor de recursos. Assinar pedido e resposta com HTTP Message
  Signatures (RFC 9421) é outra frente.

## 4. Ameaças

| ID | Ameaça | Mitigação | Regras | Risco |
| --- | --- | --- | --- | --- |
| ST-880 | Um bundle do sync troca as rotas e deixa um caminho financeiro com exigência mais fraca ou modo relaxado | Escopo por caminho; o bundle passa pela mesma checagem de rota do arquivo; rota mais larga que sirva caminho do perfil recusa o pedido | BK-FP01, BK-FP04 | Baixo |
| ST-881 | Token assinado com algoritmo fora do perfil (RS256, ou chave publicada para outro algoritmo) passa num caminho do perfil | Lista branca por configuração, checagem do perfil no cabeçalho verificado, `alg` do JWK respeitado | BK-FP02, BK-FP06 | Baixo |
| ST-882 | Token ao portador aceito num caminho financeiro porque a rota foi escrita para o cliente legado com mTLS e o DPoP nunca veio | `mtls` e `dpop-or-mtls` recusam token sem `cnf`; o certificado tem de casar com o `x5t#S256` | BK-FP03, BK-FP04 | Baixo |
| ST-883 | Rebaixamento de DPoP para certificado (ou o contrário) na `dpop-or-mtls`: token preso a uma chave apresentado sem a prova | O vínculo é conferido pelo `cnf` do próprio token: `jkt` exige a prova, `x5t#S256` exige o certificado | BK-FP03 | Baixo |
| ST-884 | `x-fapi-interaction-id` forjado ou repetido suja o rastreio do banco ou injeta texto nos logs | Só forma de UUID, um cabeçalho, o valor do gate é o que segue e volta | BK-FP08 | Baixo |
| ST-885 | Token de vida longa emitido por um provedor mal configurado continua utilizável num caminho FAPI-BR | Checagem da vida no token verificado | BK-FP07 | Baixo |
| ST-886 | Um operador põe um caminho financeiro em `monitor` "para depurar" e esquece | Caminho do perfil é sempre `enforce`; o arquivo é recusado | BK-FP04, BK-FP05 | Baixo |

## 5. Próximos passos

- Exigência de escopo por rota (o desvio acima). A revogação é feita por sinais ([ssf-signals.pt-BR.md](ssf-signals.pt-BR.md)).
- Assinatura de pedido e resposta com HTTP Message Signatures (RFC 9421) e Content-Digest (RFC 9530).
- O cabeçalho `Client-Cert` (RFC 9440) no lugar do XFCC está em outra frente; as rotas `mtls` usam o cabeçalho que a
  borda configurar.
