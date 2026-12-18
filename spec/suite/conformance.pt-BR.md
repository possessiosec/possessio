# Testes de conformidade com as normas (`BK-CF`)

[English](conformance.md) · **Português (Brasil)**

Decisão: [S-0039](adr/S-0039-conformance.pt-BR.md). Catálogo: [`spec/conformance/clauses.json`](../conformance/clauses.json). Código: `go/conformance/conformance_test.go`.

## 1. Por quê

A suite tem verificadores próprios para provas DPoP, tokens vinculados a certificado, JWS e dados de passkey. Os testes de unidade checam o que os autores lembraram. O catálogo de conformidade checa no sentido contrário: cada frase normativa das normas em que a suite se apoia aparece uma vez, com o nível que a norma dá, e o catálogo diz se um teste prova a frase, por que ela não se aplica ou por que a suite desvia de propósito. Cláusula que ninguém olhou não fica escondida, e desvio não é esquecido.

## 2. Catálogo (`BK-CF1x`)

| ID | Regra |
| --- | --- |
| BK-CF10 | O catálogo é um único arquivo JSON com uma entrada por cláusula: `id`, `source` (RFC ou documento do W3C), `section`, `level` (`MUST`, `MUST NOT`, `SHOULD`, `SHOULD NOT`), `component`, `status` e, nas testadas, `text` (a cláusula em palavras simples). Campo desconhecido é recusado. |
| BK-CF11 | `status` é `tested`, `not_applicable` ou `deviation`. `not_applicable` e `deviation` trazem `reason` com pelo menos 20 caracteres. Um `deviation` cita a mitigação e o próximo passo no motivo. |
| BK-CF12 | Toda cláusula `tested` tem exatamente uma checagem no arquivo de teste, e toda checagem tem entrada no catálogo. O teste `TestCatalogIsComplete` falha em qualquer das duas lacunas, então cláusula sem checagem, ou checagem sem cláusula, quebra a build. |
| BK-CF13 | A checagem usa a API pública do componente como um chamador usaria e afirma os dois lados quando a cláusula permite: a entrada conforme é aceita e a violadora é recusada. Quando a norma publica vetor de teste (RFC 7638 §3.1, RFC 7636 Apêndice B), a checagem usa o vetor literal. |
| BK-CF14 | As checagens rodam na lane `go` da verificação automática (`go test ./...`, com race e shuffle), então uma regressão em qualquer verificador coberto bloqueia a branch como qualquer teste falho. |

## 3. Cobertura hoje

| Norma | Testadas | Não se aplicam | Desvio |
| --- | --- | --- | --- |
| RFC 9449 (DPoP) | 15 | 1 | 0 |
| RFC 7515, 7519, 7638, 8725 (JWS, JWT, thumbprint, boas práticas de JWT) | 7 | 0 | 0 |
| RFC 8705 (tokens vinculados a certificado) | 2 | 1 | 0 |
| RFC 9068 (access tokens JWT) | 0 | 0 | 1 |
| RFC 7636 (PKCE) e WebAuthn Nível 3 | 6 | 0 | 0 |
| FAPI 2.0 Security Profile, servidor de recursos ([fapi-profile.pt-BR.md](fapi-profile.pt-BR.md)) | 7 | 1 | 1 |
| Open Finance Brasil FAPI-BR v2.2.1 e a regra do FAPI 1.0 Advanced que ele herda | 4 | 0 | 0 |
| **Total (46)** | **41** | **3** | **2** |

O desvio do FAPI 2.0 é a checagem de que o escopo cobre o recurso (§5.3.4 item 4), explicada com o próximo passo em [fapi-profile.pt-BR.md §3](fapi-profile.pt-BR.md#3-o-que-o-gate-não-cobre). A revogação (item 3) é testada com os sinais do provedor de identidade ligados ([ssf-signals.pt-BR.md](ssf-signals.pt-BR.md)). O desvio do RFC 9068 é o §4: o verificador de access token não exige `typ: at+jwt`, porque o Keycloak 26 assina access tokens com `typ: JWT`. O token continua preso por emissor, audiência, validade, chave do JWKS e vínculo DPoP ou de certificado. Próximo passo: uma configuração opcional que exige `at+jwt` onde o provedor de identidade suportar.

## 4. Ameaças

| ID | Ameaça | Mitigação | Regras |
| --- | --- | --- | --- |
| ST-349 | Uma mudança no verificador passa a aceitar em silêncio uma prova que a norma proíbe (por exemplo `alg` simétrico, segundo cabeçalho DPoP, `ath` ausente) | Uma checagem por cláusula, os dois lados afirmados, na lane `go` que bloqueia | BK-CF12, BK-CF13, BK-CF14 |
| ST-350 | O catálogo declara cobertura que nenhum teste fornece | Teste de completude nos dois sentidos; leitura estrita do JSON | BK-CF10, BK-CF12 |
| ST-351 | Um desvio aceito continua depois que o motivo sumiu | O motivo cita a mitigação e o próximo passo; os desvios ficam listados aqui e são revistos a cada troca do provedor de identidade | BK-CF11 |

## 5. Próximos passos

- Estender o catálogo para o vínculo de sessão do DBSC e para os formatos de atestação WebAuthn que a suite verifica (`packed`, `apple`, `android-key`).
- Criar a configuração opcional de `at+jwt` e passar o RFC9068-4 para `tested`.
- Rodar o mesmo catálogo contra a cópia JVM mantida para a extensão do Keycloak.
