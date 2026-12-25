# possessio-gate

[English](README.md) · **Português (Brasil)**

> Situação: **em desenvolvimento** (marco M1). Spec: [`spec/suite/edge.pt-BR.md`](../../spec/suite/edge.pt-BR.md), decisões
> [S-0001](../../spec/suite/adr/S-0001-decision-service-thin-adapters.pt-BR.md), [S-0002](../../spec/suite/adr/S-0002-signed-context-assertion.pt-BR.md),
> [S-0003](../../spec/suite/adr/S-0003-modes-and-anti-downgrade.pt-BR.md), [S-0010](../../spec/suite/adr/S-0010-envoy-reference-proxy.pt-BR.md).
> O inglês é a fonte e prevalece.

O gate é o ponto único de decisão na frente de uma API legada. Um proxy (o Envoy é a referência) pergunta ao gate
sobre cada requisição; o gate valida a prova DPoP, o token de acesso, o certificado repassado pela borda e o
vínculo com o aparelho, aplica o modo da rota e responde com um veredito e o `Possessio-Context` assinado que o
backend deve receber. Os adaptadores aplicam o veredito como veio e não têm lógica de validação.

Esta página fixa as **interfaces sobre as quais os outros módulos constroem**. Elas são estáveis no M1; uma
mudança passa primeiro por esta página.

## 1. API do pacote (`go/gate`)

| Tipo | Papel |
|---|---|
| `Gate` | `New(cfg, clock, replay, registry, key)` e `Check(*CheckRequest) Decision`. Nunca devolve erro: falha interna e pânico viram 503 `unavailable.INTERNAL`. |
| `CheckRequest` | `RequestID`, `Method`, `RawPath` (com query, como o proxy recebeu), `Authority`, `Headers` (nomes em minúsculas, todos os valores), `EdgeCaller`, `Caller`, `Body` e `BodySeen` (`false` quer dizer que o adaptador não viu o corpo inteiro). O núcleo do gate nunca lê o corpo. |
| `Decision` | `Forward`, `Kind` (`allow`, `monitor-allow`, `deny`, `challenge`, `respond`), `Status` (200; o núcleo só recusa com 401, 403, 503; uma extensão também pode recusar com 400, 404, 405, 413, 415; nunca 500 nem 502), `Reason` no formato `<etapa>.<MOTIVO>` (`route.*`, `proof.*`, `token.*`, `binding.*`, `cert.*`, `device.*`, `unavailable.*`), `Mode` efetivo, `RouteID`, `Set`/`Remove` para o backend, `ResponseHeaders`, `Body`. |
| `Registry` | `FindByJKT`, `HasBoundDevice(sub)`, `Observe(Observation)` (só acrescenta). Leitura com o cadastro fora do ar devolve erro, nunca vazio. `PostgresRegistry` (lado de leitura), `CachingRegistry` (cache de no máximo 60 s, BK-E22) e `MemoryRegistry` (laboratório). |

### Pontos de extensão (`gate/spi.go`, ligados por `gate.Options`)

| Interface | Implementada por | Contrato |
|---|---|---|
| `ProofModule` | `go/dbsc` (`Requirement() = "dbsc"`), `go/passkey` (`"step-up"`) | `Evaluate(*Context) (ModuleResult, error)`: aprovado com `AMR` extra, recusado 401/403, ou desafio com cabeçalhos; `Bound(*Context)` alimenta o anti-downgrade (BK-X3). Rota que exige um requisito sem módulo faz o gate se recusar a subir. Dependência fora do ar: erro com `errors.Is(err, ErrUnavailable)`. |
| `DecisionExtension` | `go/guard`, `go/deceive` | `Review(*Context, Decision) (*Decision, error)`. **Só restringe, imposto pelo gate**: sobre uma recusa, um retorno que repassaria é descartado e contado. Pânico ou erro vira 503. |

`Context` traz a requisição (cabeçalhos de identidade vindos de fora já removidos), `RouteID`, `Mode`, `HTU`
público, `Subject` verificado, `JKT`, `X5tS256`, `DeviceID`, claims verificadas do token, `AMR` e a primeira falha
encontrada (em `monitor` as etapas continuam rodando, para que o motivo registrado seja o que o `enforce` daria).

## 2. Ordem de decisão (BK-E21)

política da rota → prova DPoP (ordem da biblioteca, **sem** registrar o `jti`) → token de acesso (JWKS) →
certificado vindo da borda (BK-E11..E13) → vínculo do token (BK-S1) → vínculo com o aparelho (BK-S5) → módulos de
prova (DBSC, step-up) → regra de modo (formal `Suite/Gate.lean`) → `jti` registrado (set-if-absent atômico, cache
compartilhado) → asserção de contexto assinada → extensões (só restringem) → listeners.

## 3. API HTTP de verificação

`POST /v1/check` no listener de decisão (mTLS ou socket Unix). Requisição:

```json
{
  "requestId": "6f1c…",
  "method": "GET",
  "path": "/v1/accounts?page=2",
  "authority": "api.example.com",
  "headers": { "authorization": ["DPoP eyJ…"], "dpop": ["eyJ…"], "x-forwarded-client-cert": ["By=…;Hash=…;Cert=…"] },
  "body": "<base64, opcional>"
}
```

Resposta (sempre HTTP 200 para uma verificação bem formada; o veredito vem no corpo):

```json
{
  "decision": "allow",
  "status": 200,
  "reason": null,
  "mode": "enforce",
  "route": "accounts",
  "upstream": { "set": { "possessio-context": "eyJ…" }, "remove": ["possessio-context", "x-possessio-user"] },
  "response": { "headers": {}, "body": null }
}
```

`decision` é `allow`, `monitor-allow`, `deny` ou `challenge`. Verificação malformada recebe 400, e o adaptador
deve tratar qualquer resposta diferente de 200, timeout ou erro de conexão como recusa (BK-X21, ST-05).

Opcional `"tls": {"clientCertificate": "<PEM url-encoded>", "clientCertSha256": "<hex>"}` (BK-E35): o gateway
de callout declara o certificado que verificou. Com `tls` presente, `x-forwarded-client-cert` e o cabeçalho de
certificado dentro de `headers` são tratados como do cliente e descartados, mesmo vindos de chamador de borda.
O gate também serve `/v1/auth-request` para o nginx (status em `possessio-status`, BK-E36). Detalhes de cada
adaptador em [`spec/suite/adapters.pt-BR.md`](../../spec/suite/adapters.pt-BR.md).

### Verificação de vínculo do aparelho para o IdP (`POST /v1/device-binding`, BK-I24)

No listener interno (`go/adapter/internalapi`), para o `possessio-keycloak` no `/token`. Chamador autenticado por
mTLS (cadeia verificada, SAN mapeado em `POSSESSIO_GATE_TLS_CALLERS`), ou por corpo assinado com `Possessio-Signature: t=<unix>,kid=<id>,v1=<b64url HMAC-SHA256(chave, t + "." + corpo)>` (BK-I43;
`t` dentro de 60 s, chaves por `kid` em `deviceBindingKeys`, seção 5). Corpo de até 64 KiB: `{"sub","jkt","client_id","x5t#S256"?}`.
O gate faz `findByJkt`, confere `sub` e `x5t#S256`, enfileira uma observação de vínculo (rota `idp:/token`) e responde
`200 {"status":"registered|unregistered|revoked|mismatch","device_id"?}`. Aparelho de outro usuário é `mismatch`
sem `device_id`. Cadastro fora do ar, assinatura ruim ou
corpo malformado respondem 503/401/400; o IdP trata qualquer coisa diferente de 200 como indisponível e recusa o
token. O endpoint nunca muda o estado do aparelho (S-0006).

Outros listeners: `GET /v1/jwks` (chave pública da asserção, listener interno, `cache-control: max-age=60`, BK-X12), `GET /healthz`
num listener de saúde separado que nunca faz proxy (BK-E46).

## 4. Envoy `ext_authz`

O Envoy é o proxy de referência (BK-E49). O gate serve `envoy.service.auth.v3.Authorization/Check` por gRPC no
listener de decisão; `failure_mode_allow` tem de ser `false` (verificado pelo `possessio doctor`, BK-L21). A
configuração de referência fica em [`deploy/envoy/`](../../deploy/envoy/).

## 5. Configuração (`possessio-gate.json`)

Só configuração do servidor (BK-X6): arquivo montado só leitura, relido no máximo a cada 60 s; uma mudança é
auditada (quem, quando, modo antigo e novo). Arquivo inválido nunca carrega: na partida o gate se recusa a rodar,
na recarga mantém o último válido e dispara alarme.

```json
{
  "gate": { "issuer": "https://gate.internal.example.com", "assertionLifetimeSeconds": 30 },
  "token": { "issuer": "https://idp.example.com/realms/apps", "audience": "api", "jwksUri": "https://idp.example.com/…/certs" },
  "dpop": { "maxAgeSeconds": 300, "skewSeconds": 60 },
  "callers": [ { "id": "spiffe://example.com/envoy-edge", "edge": true } ],
  "edge": { "certificateSource": "rfc9440", "xfccBy": null, "certificateHeader": null },
  "deviceBindingKeys": [ { "kid": "kc-2026-12", "secret": "<base64url, ao menos 32 bytes>" } ],
  "defaultOrigin": "https://api.example.com",
  "routes": [
    {
      "id": "accounts", "match": "/v1/accounts/**", "methods": ["GET"], "origin": "https://api.example.com",
      "backend": "accounts-api", "require": "dpop+device",
      "mode": "monitor", "owner": "team-accounts", "setAt": "2026-11-28T00:00:00Z", "expiresAt": "2026-12-12T00:00:00Z",
      "changedBy": "maintainer@example.com"
    }
  ]
}
```

`dpop.maxAgeSeconds` vai de 1 a 300 e `dpop.skewSeconds` de 0 a 60; fora disso o arquivo é recusado.

- `require`: `dpop`, `dpop+device`, `dpop+device+mtls`, `mtls`, `dpop-or-mtls`, `dbsc`, `dbsc-or-dpop` (BK-E23,
  BK-FP03), além de `acr` e operações `stepUp` opcionais. `mtls` aceita token preso ao certificado do cliente
  (RFC 8705) sem DPoP; `dpop-or-mtls` aceita qualquer um dos dois vínculos e nunca token ao portador. Caminho que não
  casa com nenhuma rota recebe `require: dpop` em `enforce` (BK-X1).
- `dpop.algs`: algoritmos aceitos na prova, padrão `["ES384", "ES256"]`; também `ML-DSA-65` (BK-CA01..CA05,
  [crypto-agility.pt-BR.md](../../spec/suite/crypto-agility.pt-BR.md)). A lista sai em `WWW-Authenticate` e cada
  decisão grava `dpop_alg`. Lista vazia, nome repetido ou desconhecido recusa a partida (`DPOP_ALGS`).
- `token.algs`: algoritmos de access token aceitos, entre `RS256`, `PS256`, `ES256` e `EdDSA`; padrão
  `["RS256", "ES256"]` (BK-FP02).
- `conformance`: `{ "profile": "fapi2-sp" | "ofb-fapi-br", "paths": ["/open-banking/**"] }` liga nesses caminhos o perfil
  de servidor de recursos do FAPI 2.0 ou do Open Finance Brasil: sempre `enforce`, só token preso ao remetente, os
  algoritmos do perfil, `x-fapi-interaction-id` conferido e devolvido ([fapi-profile.pt-BR.md](../../spec/suite/fapi-profile.pt-BR.md)).
- `errors`: `{ "format": "json" | "problem" }`; `problem` manda as negativas do próprio gate como RFC 9457
  `application/problem+json`, mantendo o membro `error` (BK-PD01, BK-PD02).
- `POSSESSIO_SSF_CONFIG` (ambiente): arquivo do receptor de sinais do provedor de identidade (OpenID SSF, CAEP, RISC).
  Token revogado, sessão revogada e conta desativada caem com 401 `token.REVOKED`, `token.SESSION_REVOKED`,
  `token.ACCOUNT_DISABLED`; o push chega em `POST /v1/ssf/push` no listener interno
  ([ssf-signals.pt-BR.md](../../spec/suite/ssf-signals.pt-BR.md)).
- `mode` diferente de `enforce` exige `owner` e `expiresAt` ≤ `setAt` + 30 dias (BK-X4); depois de `expiresAt` a
  rota fica em `enforce`; alarmes 7 dias e 1 dia antes.
- `match`: caminho exato, ou prefixo terminado em `/**`. O caminho é normalizado uma vez e codificações ambíguas
  (`%2F`, `%2E`, `%5C`, `..`, `//`, `;`) são recusadas antes da busca da rota (ST-08).
- `deviceBindingKeys`: chaves HMAC que assinam o corpo de `/v1/device-binding`, por `kid` (mais de uma durante uma
  rotação). Sem elas o endpoint só aceita chamador com mTLS.
- `edge.certificateSource`: onde a borda põe o certificado do cliente. `rfc9440` (padrão, `Client-Cert` e
  `Client-Cert-Chain`, nativo na Cloudflare), `xfcc` (adaptador opcional para Envoy, Istio e F5 Distributed Cloud) ou
  `header` (PEM em `certificateHeader`, nginx). Uma fonte só; as outras são sempre removidas (BK-OS01..OS06,
  [open-standards.pt-BR.md](../../spec/suite/open-standards.pt-BR.md)).

### Recarga em execução

O `cmd/possessio-gate` relê o arquivo a cada `POSSESSIO_GATE_RELOAD_SECONDS` (de 1 a 60, padrão 60) e no `SIGHUP`.
O arquivo novo é validado inteiro, como na partida, e trocado de forma atômica: cada requisição vê a configuração
antiga ou a nova, nunca uma mistura, e os parâmetros de DPoP, token e asserção a acompanham (o cache do JWKS do IdP
fica enquanto a fonte não muda). Cada troca de modo efetivo de rota vai para o log de decisão como evento
`config-mode` (rota, antes, depois, `changedBy`, `owner`, `expiresAt`), e cada troca de arquivo como `config-reload`
com os dois hashes. Arquivo ilegível ou inválido, rota que exige módulo não registrado, rota `dpop+device+mtls` em
produção sem a CA de aparelhos, ou mudança em `challenge` ou num `flow` em `monitor` mantém a última configuração
válida e grava um evento `config-alarm` (`challenge` e ligar o `flow` carregam estado na partida; desligar o `flow`
vale na hora). `callers` e `edge.certificateHeader` só valem depois de reiniciar (o log avisa). Com o
`POSSESSIO_SYNC_CONFIG` ligado, as rotas vêm dos bundles e o arquivo só é lido na partida. Modos que vencem em 7 dias
ou 1 dia geram um evento `mode-alarm` a cada ciclo.
## 6. O que o backend recebe

`Possessio-Context`: um JWS (ES256, `typ` `possessio-context+jwt`) com `iss`, `aud` (o `backend` da rota), `iat`,
`exp` ≤ 30 s, `jti`, `sub`, `device_id`, `jkt`, `x5t#S256`, `acr`, `amr`, `mode`, `htm`, `htu`, `rid`
(BK-X10, BK-X15). Verifique com `go/pcontext` ou, num backend JVM, com o `possessio-context`.

## 7. Executando o gate (`go/cmd/possessio-gate`)

A política fica no arquivo (seção 5); o ambiente só diz onde estão as coisas. A imagem é construída por
[`deploy/gate-go/Dockerfile`](../../deploy/gate-go/Dockerfile) (produção endurecida:
[`deploy/hardening/images/gate-go.Dockerfile`](../../deploy/hardening/images/gate-go.Dockerfile)) e o laboratório
por [`deploy/lab/`](../../deploy/lab/README.pt-BR.md).

| Variável | Padrão | Significado |
|---|---|---|
| `POSSESSIO_GATE_CONFIG` | `/etc/possessio/possessio-gate.json` | Arquivo de política |
| `POSSESSIO_GATE_LISTEN` | `127.0.0.1` | Endereço dos listeners |
| `POSSESSIO_GATE_DECISION_PORT`, `_GRPC_PORT`, `_INTERNAL_PORT`, `_HEALTH_PORT` | 9001, 9191, 9002, 9003 | `/v1/check`, `/v1/authz` e `/v1/auth-request`; `ext_authz`; `/v1/jwks` e `/v1/device-binding`; `/healthz` |
| `POSSESSIO_GATE_RELOAD_SECONDS` | 60 | Intervalo de releitura do arquivo de política (de 1 a 60; seção 5) |
| `POSSESSIO_GATE_TLS_CERT_FILE`, `_TLS_KEY_FILE`, `_TLS_CLIENT_CA_FILE`, `_TLS_CALLERS` | nenhum | Com eles os listeners de decisão, interno e gRPC exigem certificado do cliente, e o chamador sai do SAN verificado. Para `/v1/device-binding` por mTLS, inclua o SAN do IdP em `_TLS_CALLERS` |
| `POSSESSIO_GATE_LOOPBACK_CALLER` | nenhum | Só sem TLS: id de chamador dado às conexões de `127.0.0.1` (proxy no mesmo namespace de rede) |
| `POSSESSIO_GATE_ASSERTION_KEY` | obrigatório | Chave da asserção: arquivo (só laboratório), AWS KMS ou Vault Transit (`go/keys`). `generate` cria uma chave efêmera (só laboratório) |
| `POSSESSIO_REPLAY` | `redis` | `redis` exige `POSSESSIO_REDIS_URL` (senha em `POSSESSIO_REDIS_PASSWORD_FILE`, mTLS por `POSSESSIO_REDIS_TLS_*_FILE`). `memory` só no laboratório |
| `POSSESSIO_REGISTRY` | `postgres` | `postgres` exige `POSSESSIO_REGISTRY_JDBC_URL` (senha em `POSSESSIO_REGISTRY_PASSWORD_FILE`), com o papel `possessio_gate` de `deploy/sql/gate-read-side.sql`. `memory` (vazio) só no laboratório |
| `POSSESSIO_SYNC_CONFIG` | nenhum | Liga o sync do plano de controle (`go/cpsync`). `possessio-gate sync-trust -config ARQUIVO -out /etc/possessio/sync-trust/trust.json` grava só as chaves públicas do piso, para a console conferir o pacote aplicado (BK-CO39) |
| `POSSESSIO_REONBOARD_CONFIG` | nenhum | Liga as páginas da passkey nas rotas `"require": "reonboard"` (`go/reonboard`, S-0018): JSON da aplicação protegida (campos, pontos de login, modo de cadastro, marca, aplicação, diretório e relay SMTP opcionais, arquivo do cadastro); formato em `go/cmd/possessio-gate/reonboard.go`. Chaves em `POSSESSIO_REONBOARD_PSEUDONYM_KEY_FILE`, `_CODE_KEY_FILE` e `_DBSC_KEY_FILE` (base64url, 32 bytes ou mais, iguais em todas as réplicas). Uma réplica do gate até o armazenamento compartilhado. O cadastro é `email` por padrão (login e senha da aplicação e um código ao e-mail cadastrado); `"enroll": "password"` dispensa o código e tem **risco Alto** ([ST-1111](../../spec/suite/threat-model.pt-BR.md)): quem tem a senha roubada se cadastra antes do dono numa conta ainda sem passkey. Só ligue de forma explícita; o gate registra o aviso na partida e grava `enroll_password_on` na trilha de auditoria |
| `POSSESSIO_GATE_LAB` ou `POSSESSIO_GATE_PROFILE=lab` | `false` | Libera os valores de laboratório acima. Nunca em produção |

Na partida, arquivo inválido ou dependência sem configuração para o gate com código de saída 2.
`possessio-gate healthcheck` serve à imagem sem shell.

Ainda não feito no gate: nonce sem estado, ligar o módulo step-up, os pacotes do guard e o armazenamento do DBSC no
`cmd/possessio-gate`, recarga da configuração em execução, o listener interno do JWKS e do `/v1/device-binding`,
verificação de deriva do relógio por SNTP (BK-E47) e o perfil D (gate termina o TLS) no laboratório.


### Credenciais ilegíveis

Antes de decidir o modo, a entrada distingue credencial ausente, uma credencial legível e uma forma inválida ou ambígua. A forma inválida de `Authorization` ou `DPoP` é recusada mesmo em `monitor` e `off`. Nas rotas DBSC e mistas, os cookies de sessão reconhecidos são validados antes da escolha da prova. Credenciais ausentes continuam sujeitas à política da rota.

O pré-filtro de `Authorization` aceita uma credencial no formato token68, como Basic, Bearer e DPoP. Esquemas que dependem de parâmetros estruturados, como Digest, não são interpretados por esse filtro e precisam de uma decisão explícita de compatibilidade antes do rollout.

### Pré-verificação do Redis de revogação SSF

Com as mesmas variáveis Redis do gateway já definidas, execute
`possessio-gate check-ssf-redis` antes de habilitar o receptor SSF. O comando não
inicia o gateway nem exige PostgreSQL. Ele exige o perfil de transporte de
produção (mTLS, usuário ACL e senha por arquivo), retorna código 0 só se os
quatro espaços de chaves SSF permitirem as operações exigidas, e indica a etapa
da falha sem imprimir segredos nem respostas do Redis.

A verificação grava chaves aleatórias temporárias com TTL de 60 segundos, sem
usar identificadores de contas ou sessões. Não é um healthcheck periódico, não
envia um evento de revogação e não muda a política de inicialização existente.
Para verificar manualmente com Redis real isolado, compile o binário do gateway e
rode `bash deploy/lab/ssf-redis-preflight.sh /caminho/possessio-gate /caminho/redis-server`.
O laboratório exige Bash, OpenSSL e Bun; o Redis escuta apenas em loopback.
