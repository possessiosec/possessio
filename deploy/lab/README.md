# Gate lab (profile A)

**English** · [Português (Brasil)](README.pt-BR.md)

Envoy, `possessio-gate`, Redis, PostgreSQL and an echo backend on your machine. Envoy and the gate share one
network namespace: the gate listens only on `127.0.0.1` and recognizes Envoy as the declared loopback caller
(`POSSESSIO_GATE_LOOPBACK_CALLER`). Passwords are fixed and the edge has no TLS, so ports are bound to
`127.0.0.1`. This is never a production layout; production starts from [`deploy/envoy/envoy.yaml`](../envoy/envoy.yaml).

```sh
(cd go && CGO_ENABLED=0 go build -trimpath -ldflags='-s -w' -o build/possessio-gate ./cmd/possessio-gate)
docker compose -f deploy/lab/compose.yaml up -d --build
deploy/lab/smoke.sh
```

Envoy calls `possessio-waf` (Coraza, S-0021) over `ext_proc` before the gate; build the binary with `go build -tags no_fs_access ./cmd/possessio-waf` (see `deploy/waf`); the initial mode is `monitor`. End-to-end test of the WAF: `deploy/waf/smoke.sh`.

`smoke.sh` checks that an `enforce` route without a proof gets 401 with `WWW-Authenticate: DPoP`, that a path
with no route falls back to `dpop` in `enforce`, and that the health listener answers `/healthz` and never
proxies. Stopping the gate container makes Envoy answer 503 (`failure_mode_allow: false`).

| Variable | Default | Use |
|---|---|---|
| `POSSESSIO_LAB_REDIS_IMAGE` | `cgr.dev/chainguard/redis:latest` | Redis image |
| `POSSESSIO_LAB_POSTGRES_IMAGE` | `cgr.dev/chainguard/postgres:latest` | PostgreSQL image; runs `deploy/sql/gate-read-side.sql` on first start (mounted both in `/var/lib/postgres/initdb`, read by Chainguard, and in `/docker-entrypoint-initdb.d`, read by the official image; checked by `deploy/lab/test/postgres-init.test.sh`) |
| `POSSESSIO_LAB_ENVOY_IMAGE` | `envoyproxy/envoy:v1.36.13` | Envoy image |

The assertion key is generated at start (`POSSESSIO_GATE_ASSERTION_KEY=generate`, lab only); the gate does not publish a JWKS endpoint yet. The token section of [`possessio-gate.lab.json`](possessio-gate.lab.json)
has an empty JWKS: point `token.jwksUri` at the lab IdP to accept real tokens. A route in `monitor` needs
`owner`, `setAt` and `expiresAt` within 30 days; the gate reads the file at start, so restart it after a change.
