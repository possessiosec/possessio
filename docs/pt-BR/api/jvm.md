# Referência da API: integração JVM (`possessio-server`)

[English](../../api/jvm.md) · **Português (Brasil)** · [Español](../../es/api/jvm.md) · [简体中文](../../zh-Hans/api/jvm.md)

Pacote `dev.possessio.server`. JVM 17, sem dependências. As exceções carregam só um motivo, nunca o proof nem o token.

## `DPoPProofValidator`

Valida um proof DPoP na ordem do [`spec/README.pt-BR.md` §6](../../../spec/README.pt-BR.md#6-validação-no-servidor). Só ES256. Seguro entre threads.

| Membro | Descrição |
|---|---|
| `static builder()` | |
| `validate(DPoPRequest) throws DPoPValidationException → ValidatedProof` | Roda todas as checagens; grava `(jkt, jti)` no cache de replay só se todas passarem |
| `static ath(String accessToken)` | `base64url(SHA-256(token))` |
| `MAX_PROOF_LENGTH = 8192` | Tamanho máximo aceito do cabeçalho |

### `DPoPProofValidator.Builder`

| Método | Padrão | Descrição |
|---|---|---|
| `clock(Clock)` | `Clock.systemUTC()` | |
| `maxAge(Duration)` | 300 s | `iat` mais antigo aceito. Com nonce obrigatório, 60 s costuma bastar |
| `clockSkew(Duration)` | 60 s | Tolerância para `iat` no futuro |
| `replayCache(ReplayCache)` | `InMemoryReplayCache` | Use um cache compartilhado com vários nós |
| `nonceVerifier(NonceVerifier)` | nenhum | Confere o nonce quando presente |
| `requireNonce(boolean)` | `false` | Todo proof precisa trazer um nonce válido. Exige um verificador |

### Checagens, na ordem

| # | Checagem | Motivo da recusa |
|---|---|---|
| 1 | Exatamente um cabeçalho `DPoP`, sem vírgula, até 8 KiB | `MISSING`, `MULTIPLE`, `MALFORMED` |
| 2 | Três partes base64url, header e payload em JSON estrito, sem `crit` | `MALFORMED` |
| 3 | `typ` = `dpop+jwt`, `alg` = `ES256` | `TYP`, `ALG` |
| 4 | `jwk` pública P-256 sem `d`, coordenadas de 32 bytes, ponto na curva; assinatura válida | `JWK`, `SIGNATURE` |
| 5 | `htm` igual ao método; `htu` igual à URL pública esperada depois da normalização | `HTM`, `HTU` |
| 6 | `iat` inteiro dentro de `[agora − maxAge, agora + clockSkew]` | `IAT` |
| 7 | Nonce válido quando exigido, ou quando presente com verificador | `NONCE` |
| 8 | `jti` com 8 a 128 caracteres | `MALFORMED` |
| 9 | `ath` bate com o token; `jkt` bate com `cnf.jkt` | `ATH`, `JKT_MISMATCH` |
| 10 | `(jkt, jti)` não visto dentro de `maxAge + clockSkew` | `JTI` |

## `DPoPRequest` (record)

`DPoPRequest(List<String> dpopHeaders, String method, String htu, String accessToken, String expectedJkt)`

| Campo | Descrição |
|---|---|
| `dpopHeaders` | **Todos** os valores recebidos do cabeçalho `DPoP`, para detectar duplicatas |
| `method` | Método HTTP |
| `htu` | URL pública da chamada (veja `PublicHtu`) |
| `accessToken` | Token de `Authorization: DPoP`, ou `null` no token endpoint |
| `expectedJkt` | O `cnf.jkt` do token, ou `null` |

## `ValidatedProof` (record)

`jkt`, `jti`, `issuedAt`, `nonce`. Registre o `jkt`; nunca o proof nem o token.

## `DPoPValidationException`

| Membro | Descrição |
|---|---|
| `reason()` | `MISSING`, `MULTIPLE`, `MALFORMED`, `TYP`, `ALG`, `JWK`, `SIGNATURE`, `HTM`, `HTU`, `IAT`, `NONCE`, `JTI`, `ATH`, `JKT_MISMATCH`. Use em métricas de recusa |
| `errorCode()` | `use_dpop_nonce` para `NONCE`, `invalid_token` para `MISSING`, `invalid_dpop_proof` nos demais |
| `useDPoPNonce()` | `true` para `NONCE`: mande um `DPoP-Nonce` novo |
| `wwwAuthenticate()` | `DPoP error="…", algs="ES384 ES256"`, para respostas 401 |
| `tokenEndpointBody()` | `{"error":"…"}`, para respostas 400 no token endpoint |

## `TokenBinding`

| Membro | Descrição |
|---|---|
| `parseAuthorization(String header) → Authorization(scheme, token)` | Lança `IllegalArgumentException` sem esquema ou sem token |
| `check(Map<String,Object> cnf, String scheme, String proofJkt, String presentedX5t) throws TokenBindingException → Result` | Anti-downgrade (`BK-S1`): `cnf.jkt` exige o esquema `DPoP` e um proof dessa chave; `cnf.x5t#S256` exige o mesmo certificado |
| `Result` | `BEARER`, `DPOP`, `MTLS`, `DPOP_AND_MTLS` |

### `TokenBindingException`

`reason()`: `DOWNGRADE` (token vinculado enviado como Bearer), `MISSING_PROOF`, `JKT_MISMATCH`, `MISSING_CERTIFICATE`, `CERTIFICATE_MISMATCH`. Responda 401 `invalid_token`.

## `DeviceBinding` e `DeviceRecord`

Vínculo ao aparelho no servidor (`BK-S5`), o padrão recomendado: DPoP obrigatório, `cnf.x5t#S256` opcional.

| Membro | Descrição |
|---|---|
| `record DeviceRecord(String deviceId, String subject, Set<String> registeredJkts, Optional<String> certificateX5t, boolean active)` | Entrada do cadastro, gravada só pelo serviço de matrícula |
| `static DeviceRecord check(Optional<DeviceRecord> device, String tokenSubject, String proofJkt, String presentedX5t) throws DeviceBindingException` | Aparelho ativo do mesmo subject, chave do proof registrada para ele; um certificado apresentado precisa ser igual a `certificateX5t` |

`DeviceBindingException.reason()`: `UNKNOWN_DEVICE`, `REVOKED`, `USER_MISMATCH`, `KEY_NOT_REGISTERED` (sem proof, ou chave não registrada), `CERTIFICATE_MISMATCH`.

## `PublicHtu`

| Membro | Descrição |
|---|---|
| `normalize(String url)` | Mesma regra dos clientes (`BK-P5`) |
| `from(String scheme, String hostPort, String rawPath)` | Monta o `htu` público a partir de valores confiáveis da borda (por exemplo `X-Forwarded-Proto`, `X-Forwarded-Host`) e do caminho bruto da requisição. Recusa `@` e hosts malformados; descarta query e fragmento |

## Nonces

| Tipo | Descrição |
|---|---|
| `NonceVerifier` | `boolean isValid(String nonce)` |
| `NonceKey(String kid, byte[] secret)` | Chave HMAC com um identificador que viaja dentro do nonce. `kid`: 1 a 16 caracteres `[A-Za-z0-9_-]`; segredo de pelo menos 32 bytes, igual em todos os nós |
| `StatelessNonceService(List<NonceKey> keys, Duration window, Clock clock)` | Nonce `<kid>.<janela>.<HMAC>`. A primeira chave emite (`current()`, `currentKid()`), todas validam; aceita a janela atual e a anterior. `StatelessNonceService(byte[] secret, …)` continua funcionando, com kid `k0` |

**Troca da chave HMAC** (`BK-S6`) sem quebrar quem já tem um nonce: publique `[nova, antiga]` em todos os nós, espere pelo menos duas janelas e então publique `[nova]`.

## Access tokens e JWKS

| Tipo | Descrição |
|---|---|
| `JwksSource` | `String fetch() throws IOException`: o seu cliente HTTP, com timeout curto |
| `JwksKeyResolver(JwksSource, Duration minRefetchInterval, [Duration refreshInterval, [Duration maxStaleness,]] Clock)` | `resolve(kid, alg)`, `invalidate()`. Várias chaves por conjunto (RS256 ≥ 2048 bits, ES256), `use=enc` ignorado; nada é aceito sem chave (`BK-S7`). Cada busca com sucesso substitui o conjunto inteiro, e o conjunto é buscado de novo a cada `refreshInterval` (padrão 5 min): uma chave retirada pelo IdP para de verificar nesse prazo. Um `kid` desconhecido dispara no máximo uma busca extra por `minRefetchInterval`. Busca que falha mantém as chaves conhecidas e é repetida no máximo uma vez por `minRefetchInterval`; sem busca bem-sucedida há `maxStaleness` (padrão 1 h), toda chave é recusada (falha fechada). `invalidate()` força a busca na próxima chamada, por exemplo num aviso de rotação do IdP |

| `AccessTokenVerifier.builder().keys(r).issuer(…).audience(…).clock(…).clockSkew(…)` | `verify(jwt)` → `VerifiedToken` (`claims()`, `subject()`, `cnf()`): assinatura, `exp`, `nbf`, `iss`, `aud` |
| `TokenVerificationException.reason()` | `MALFORMED`, `ALG`, `UNKNOWN_KEY`, `SIGNATURE`, `EXPIRED`, `NOT_YET_VALID`, `ISSUER`, `AUDIENCE`. Responda 401 `invalid_token` |

## Suíte de contrato

`dev.possessio.server.contract`: `ContractSuite.run(json, Adapter)`, `Adapter`, `PossessioAdapter`, `ContractAdapterMain` (CLI em JSON lines). Casos e protocolo em [`spec/contract/`](../../../spec/contract/README.pt-BR.md). Um plugin de gateway que embrulhe o Possessio precisa passar nos mesmos casos (`BK-S8`).

## Cache de replay

| Tipo | Descrição |
|---|---|
| `ReplayCache` | `boolean firstSeen(String jkt, String jti, Duration ttl)`: grava o par e devolve `true` se ele era novo. **Precisa ser atômico** (por exemplo, `SET NX PX` do Redis) |
| `InMemoryReplayCache()` / `(Clock)` | Um nó só e testes. Limpa as entradas vencidas acima de 100 000 entradas |

## Certificados

| Tipo | Membros |
|---|---|
| `CertificateBinding` | `x5tS256(byte[] der)`, `x5tS256FromHex(String hex)` |
| `Xfcc` | `parse(String header) → List<Element>`, no estilo do Envoy `By=…;Hash=…;Cert="…";Chain="…";Subject="…";URI=…;DNS=…`, um elemento por salto |
| `Xfcc.Element` | `by`, `hash`, `cert`, `chain`, `subject`, `uris`, `dns`; `x5tS256()`, `certificateDer()`, `uriWithPrefix(String)` |

## Utilitários

| Tipo | Membros |
|---|---|
| `Jwk` | `thumbprint(Map<String,Object>)` (RFC 7638 para EC, RSA, OKP), `p256PublicKey(Object)` (importação estrita) |
| `Json` | `parseObject(String)`: parser estrito que recusa membros duplicados, aninhamento profundo e dados sobrando |
