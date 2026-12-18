# Sinais do provedor de identidade, problem details e VEX (`BK-RV`, `BK-PD`, `BK-SC`)

[English](ssf-signals.md) · **Português (Brasil)**

Decisão: emenda ao [S-0063](adr/S-0063-fapi-profile.pt-BR.md). Código: `go/ssfrecv/`, `go/gate/gate.go` (`revocation`),
`go/gate/redis_ssf.go`, `go/gate/problem.go`, `go/cmd/possessio-gate/ssf.go`, `tools/release/vex.ts`. Testes:
`go/ssfrecv/ssf_test.go`, `go/gate/revocation_test.go`, `go/gate/redis_ssf_test.go`, `go/gate/problem_test.go`,
`go/cmd/possessio-gate/ssf_test.go`, `tools/release/vex.test.ts`, e a cláusula `FAPI2SP-5.3.4-3-revocation` conferida por
`go/conformance/fapi_test.go`.

## 1. Por quê

Um access token preso ao remetente não serve ao ladrão sem a chave, mas um token levado junto com o aparelho, ou de
uma conta que o banco acabou de desativar, continua valendo até vencer. O FAPI 2.0 §5.3.4 pede que o servidor de
recursos confira a revogação, e o S-0063 deixou isso como desvio. O OpenID Shared Signals Framework deixa o provedor
de identidade avisar o gate na hora ("sessão revogada", "conta desativada"), sem consulta a cada pedido e sem mudar a
aplicação legada.

Versões conferidas em 2026-12-10: OpenID Shared Signals Framework 1.0, OpenID CAEP 1.0 e OpenID RISC 1.0, todos
finais (setembro de 2025); RFC 8417 (SET), RFC 8935 (push), RFC 8936 (poll), RFC 9493 (identificadores de sujeito),
RFC 9457 (problem details), OpenVEX 0.2.0.

## 2. Sinais (`BK-RV`)

| ID | Regra |
| --- | --- |
| BK-RV01 | `POSSESSIO_SSF_CONFIG` aponta um JSON: `issuer`, `audience`, um de `jwksUri` (https) ou `jwks`, `delivery` (`urn:ietf:rfc:8935` ou `urn:ietf:rfc:8936`), e opcionais `algs`, `subjectIssuer`, `retainSeconds` (900 s a 30 dias, padrão 1 dia), `maxAgeSeconds`, e no poll `pollEndpoint` (https) e `pollTokenFile`. Um SET só é aceito com `typ` `secevent+jwt`, assinatura do JWKS do transmissor com algoritmo permitido, `iss` igual a `issuer`, `audience` em `aud`, sem `sub` e sem `exp` (SSF §4.1), `iat` dentro de `maxAgeSeconds` e não adiante do relógio, `jti` e `sub_id`. As recusas usam os códigos do RFC 8935: `invalid_request`, `invalid_key`, `invalid_issuer`, `invalid_audience`, `authentication_failed`. |
| BK-RV02 | Push: `POST /v1/ssf/push` no listener interno do gate, `Content-Type: application/secevent+jwt`, até 64 KiB. 202 sem corpo quando aceito, 400 com `{"err","description"}` e `Content-Language` quando recusado, 503 com `Retry-After` quando o armazenamento cai (o transmissor reenvia). O SET assinado autentica o transmissor. |
| BK-RV03 | Poll: o gate manda `{"maxEvents":100,"returnImmediately":true,"ack":[...],"setErrs":{...}}` com o bearer lido de `pollTokenFile` a cada pedido. SET aceito é confirmado, recusado volta em `setErrs`, e o que falhou no armazenamento não é nem um nem outro, e vem de novo. |
| BK-RV04 | Sujeitos (RFC 9493, SSF §3): `iss_sub`; `opaque` (o `sub` do token, com `subjectIssuer` como emissor, padrão o emissor dos tokens); `complex` com `user` e `session` opaca (casada com o `sid` do token). Outros formatos (e-mail, telefone, só aparelho) são aceitos e registrados como não casados. |
| BK-RV05 | Eventos. Corte (cai todo token do sujeito emitido até o evento): CAEP `session-revoked` sem sessão, `token-claims-change`, `credential-change` com `change_type` `revoke` ou `delete`, `assurance-level-change` com `change_direction` `decrease`, `device-compliance-change` para `not-compliant`; RISC `credential-compromise`, `account-credential-change-required` e o obsoleto `sessions-revoked`. Marca de sessão: CAEP `session-revoked` com sessão. Bloqueio até reativar, mais um corte: RISC `account-disabled`, `account-purged`. Desbloqueio: RISC `account-enabled`. O resto (nível de risco, sessão aberta, troca de identificador, verificação e atualização do stream SSF, tipos desconhecidos) é aceito e só registrado. |
| BK-RV06 | SET já visto (mesmo `jti`, dentro de `maxAgeSeconds`) é respondido como aceito e não é aplicado de novo. SET recusado não queima o `jti`. O `jti` só é gravado depois de todas as marcas do SET: SET que falha no armazenamento no meio não é confirmado e, quando o transmissor o envia de novo, é aplicado, não tomado por repetido. |
| BK-RV07 | Toda escrita guarda o mais novo: o corte fica com o instante maior, e o estado da conta fica com o evento de instante mais recente. Evento entregue atrasado nunca desfaz um mais novo. |
| BK-RV08 | As chaves do armazenamento são hash de emissor e sujeito (ou sessão); o `sub` nunca é guardado nem registrado em claro. |
| BK-RV09 | O instante do evento é `event_timestamp` (segundos), ou o `iat` do SET, e nunca depois do recebimento: um corte nunca mata token emitido depois que o gate recebeu o sinal. |
| BK-RV10 | Com o receptor ligado, todo access token conferido passa pela checagem: conta desativada dá 401 `token.ACCOUNT_DISABLED`, token com `iat` até o corte (ou sem `iat` quando há corte) dá 401 `token.REVOKED`, token cujo `sid` está marcado dá 401 `token.SESSION_REVOKED`, sempre com `WWW-Authenticate` `invalid_token`. O cliente busca token novo; o provedor de identidade, que mandou o sinal, decide se emite. |
| BK-RV11 | Armazenamento fora do ar é 503 `unavailable.REVOCATION`, nunca "não revogado". |
| BK-RV12 | Com o cache de jti no Redis, as marcas vão para o mesmo Redis, e um sinal entregue a uma instância do gate vale em todas. O usuário da ACL do Redis precisa de `+eval` além de `+get` e `+set`. Com o cache em memória, as marcas só valem naquela instância e o gate avisa ao subir. |
| BK-RV13 | `silenceAlarmSeconds` (0 a 7 dias, padrão desligado, ou o dobro do intervalo de verificação quando há `verification`): nenhum SET aceito nesse tempo abre um evento de auditoria `ssf-alarm` (`alarm` `silence`, `state` `open`), que chega ao SIEM como qualquer evento; o próximo SET aceito fecha (`state` `closed`). O alarme sai na troca, nunca a cada checagem. |
| BK-RV14 | `verification` `{endpoint (https), streamId, tokenFile, intervalSeconds (300 a 86400, padrão 3600)}`: a cada intervalo o gate pede ao transmissor um evento de verificação com um `state` aleatório novo (SSF 1.0 §8.1.4.2, bearer de `tokenFile`). `state` que não volta antes do próximo pedido, ou pedido recusado pelo transmissor, abre `ssf-alarm` `verification`; o `state` devolvido fecha. Stream quieto sem revogação se distingue de stream morto. |

## 3. Problem details (`BK-PD`)

| ID | Regra |
| --- | --- |
| BK-PD01 | `errors.format` em `possessio-gate.json` é `json` (padrão, o corpo de sempre) ou `problem`. |
| BK-PD02 | Com `problem`, as negativas do próprio gate (deny e indisponível) saem como `application/problem+json` (RFC 9457) com `type` `about:blank`, `title` o texto do status HTTP, `status` e o mesmo membro `error` de antes, e SDKs e clientes que leem `error` continuam funcionando. O motivo interno só aparece onde já aparecia (503). Nenhum `detail` ou `instance` leva dado do pedido. Resposta da aplicação legada nunca é tocada. |

## 4. VEX no release (`BK-SC`)

| ID | Regra |
| --- | --- |
| BK-SC01 | O release publica `possessio-gate.openvex.json` (OpenVEX 0.2.0) ao lado dos SBOMs CycloneDX e SPDX, assinado sem chave longa como os outros artefatos. O `govulncheck -format openvex` decide, pela análise de chamadas, se cada vulnerabilidade conhecida de uma dependência alcança o binário do gate; o `tools/release/vex.ts` confere a forma (status e justificativa do OpenVEX, produtos presentes) e põe autor e `@id` da release. |

## 5. Ameaças

| ID | Ameaça | Mitigação | Regras | Risco |
| --- | --- | --- | --- | --- |
| ST-890 | Um token roubado junto com o aparelho, ou de uma conta que o banco acabou de desativar, continua valendo até vencer | Marcas de corte, sessão e bloqueio conferidas em todo token verificado | BK-RV05, BK-RV10 | Baixo |
| ST-891 | Sinais chegam fora de ordem (poll, reenvio) e um "desativada" atrasado desfaz um "reativada" mais novo, ou o contrário | O mais novo vence em toda escrita | BK-RV07 | Baixo |
| ST-892 | Várias instâncias do gate: o sinal chega a uma e as outras continuam aceitando o token | Marcas no Redis compartilhado; aviso quando o cache é em memória | BK-RV12 | Baixo |
| ST-893 | Um SET antigo é repetido para bloquear de novo uma conta já reativada | `jti` lembrado por `maxAgeSeconds`, `iat` velho recusado, o mais novo vence | BK-RV01, BK-RV06, BK-RV07 | Baixo |
| ST-894 | O armazenamento de revogação falha e o gate deixa passar token revogado | Armazenamento fora é 503, não "vale" | BK-RV11 | Baixo |
| ST-895 | Ligar problem details quebra clientes que leem `{"error"}` | Opcional; o membro `error` fica com o mesmo valor | BK-PD01, BK-PD02 | Baixo |
| ST-896 | O corpo do problema vaza o motivo interno ou dado do pedido ao atacante | Só `type`, `title`, `status`, `error`; o motivo só no 503, como antes | BK-PD02 | Baixo |
| ST-897 | Um VEX diz "não afetado" para uma vulnerabilidade que alcança o gate, ou um VEX forjado circula | Análise de chamadas do govulncheck, conferência de forma, assinatura sem chave longa com a identidade do release | BK-SC01 | Baixo |
| ST-898 | Um atacante posta SETs forjados em `/v1/ssf/push` para desativar contas (negação de serviço) | Só assinatura do transmissor configurado, `iss` e `aud` conferidos, listener interno | BK-RV01, BK-RV02 | Baixo |
| ST-899 | O transmissor pausa ou derruba o stream e o gate deixa de saber das revogações sem ninguém notar | Verificação periódica com state novo e alarme de silêncio, os dois como eventos de auditoria ao SIEM | BK-RV03, BK-RV13, BK-RV14 | Baixo |

## 6. Fora do escopo

- Gestão do stream (criar o stream, incluir sujeitos, pedir verificação) é feita pelo operador no transmissor. O gate
  só recebe.
- Introspecção RFC 7662: os sinais a dispensam para revogação; a suficiência do escopo (§5.3.4 item 4) continua desvio
  do S-0063.
- SET com `iat` mais velho que `maxAgeSeconds` (padrão 1 dia, no máximo 7 dias) é recusado com `invalid_request`. Se
  o gate ou o seu armazenamento ficar fora do alcance por mais que isso, as revogações pendentes no transmissor se
  perdem quando enfim chegam: o operador precisa fazer o transmissor reenviá-las com `iat` novo, ou revogar no
  provedor de identidade por outro meio (desativar a conta, trocar a chave que assina os tokens).
- Avisos CSAF, STIX/TAXII e troca de token (RFC 8693) foram avaliados e ficaram de fora: servem ao fornecedor ou pedem
  serviços novos no provedor de identidade, e não ajudam a proteger a aplicação legada.
