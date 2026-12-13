# Gate measurement lab

**English** · [Português (Brasil)](README.pt-BR.md)

Profile A of `deploy/lab` with one change: Envoy has a second listener, `8082`, identical to `8080` but without
`ext_authz`, so the latency the gate adds can be read as the difference. The gate (`gate-go`, from `go/`) shares
Envoy's network namespace.

```bash
(cd go && CGO_ENABLED=0 go build -trimpath -ldflags='-s -w' -o build/possessio-gate ./cmd/possessio-gate \
        && CGO_ENABLED=0 go build -o "$BENCH_DIR/possessio-bench" ./cmd/possessio-bench)
"$BENCH_DIR/possessio-bench" setup -dir "$BENCH_DIR"  # test keys, possessio-gate.json with the JWKS, device SQL
docker compose -p lab -f deploy/lab/bench/compose.yaml up -d envoy redis postgres backend
deploy/lab/bench/measure.sh gate-go
```

`measure.sh` prints five starts (from container start to the first correct *allow*, with proof and token verified),
RSS after start, then 20,000 measured requests after warm-up in each scenario: refusal without a token through Envoy,
allowed request with a fresh proof through Envoy, the same on `8082` (baseline), the gate alone over gRPC (refusal and
allow) and the allowed path with 16 concurrent connections; at the end, CPU seconds spent and RSS.

The *allow* path is the whole profile A decision on the `dpop+device` route: ES256 proof with `ath`, ES256 access
token, anti-downgrade, registry lookup (cached), `SET NX` in Redis, the binding observation handed to a bounded queue that writes to PostgreSQL off the request path
(an observation is dropped when the queue is full) and the ES256 `Possessio-Context`. The refusal is `token.MISSING`/`proof.MISSING` (401).

The CPU-only microbenchmark (no network) is `go/cmd/possessio-microbench`, over `possessio-bench fixture`.
`measure-waf.sh` measures `possessio-waf` in front of the gate.
