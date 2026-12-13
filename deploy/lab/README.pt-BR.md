# Laboratório do gate (perfil A)

[English](README.md) · **Português (Brasil)**

Envoy, `possessio-gate`, Redis, PostgreSQL e um backend de eco na sua máquina. O Envoy e o gate compartilham um
namespace de rede: o gate só escuta em `127.0.0.1` e reconhece o Envoy como o chamador de loopback declarado
(`POSSESSIO_GATE_LOOPBACK_CALLER`). As senhas são fixas e a borda não tem TLS, então as portas ficam presas a
`127.0.0.1`. Isso nunca é layout de produção; produção parte de [`deploy/envoy/envoy.yaml`](../envoy/envoy.yaml).

```sh
(cd go && CGO_ENABLED=0 go build -trimpath -ldflags='-s -w' -o build/possessio-gate ./cmd/possessio-gate)
docker compose -f deploy/lab/compose.yaml up -d --build
deploy/lab/smoke.sh
```

O Envoy chama o `possessio-waf` (Coraza, S-0021) por `ext_proc` antes do gate; o binário sai de `go build -tags no_fs_access ./cmd/possessio-waf` (veja `deploy/waf`) e o modo inicial é `monitor`. Teste ponta a ponta do WAF: `deploy/waf/smoke.sh`.

O `smoke.sh` verifica que uma rota `enforce` sem prova recebe 401 com `WWW-Authenticate: DPoP`, que um caminho
sem rota cai em `dpop` no `enforce` e que o listener de saúde responde `/healthz` e nunca faz proxy. Parar o
contêiner do gate faz o Envoy responder 503 (`failure_mode_allow: false`).

| Variável | Padrão | Uso |
|---|---|---|
| `POSSESSIO_LAB_REDIS_IMAGE` | `cgr.dev/chainguard/redis:latest` | Imagem do Redis |
| `POSSESSIO_LAB_POSTGRES_IMAGE` | `cgr.dev/chainguard/postgres:latest` | Imagem do PostgreSQL; roda `deploy/sql/gate-read-side.sql` na primeira partida (montado em `/var/lib/postgres/initdb`, que a Chainguard lê, e em `/docker-entrypoint-initdb.d`, que a oficial lê; conferido por `deploy/lab/test/postgres-init.test.sh`) |
| `POSSESSIO_LAB_ENVOY_IMAGE` | `envoyproxy/envoy:v1.36.13` | Imagem do Envoy |

A chave da asserção é gerada na partida (`POSSESSIO_GATE_ASSERTION_KEY=generate`, só laboratório); o gate ainda não publica um endpoint de JWKS. A seção do token em [`possessio-gate.lab.json`](possessio-gate.lab.json) tem
JWKS vazio: aponte `token.jwksUri` para o IdP do laboratório para aceitar tokens reais. Rota em `monitor` precisa
de `owner`, `setAt` e `expiresAt` em até 30 dias; o gate lê o arquivo na partida, então reinicie-o depois de mudar.
