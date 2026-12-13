# possessio-waf (Coraza in front of the gate)

**English** · [Português (Brasil)](README.pt-BR.md)

Possessio's signature WAF: [Coraza](https://coraza.io) 3.8.1 with OWASP CRS 4.25 in native Go, called by Envoy over
`ext_proc` **before** the gate's `ext_authz`, on every route. Decision in
[S-0021](../../spec/suite/adr/S-0021-waf.md), rules in [waf.md](../../spec/suite/waf.md).

```sh
docker build -f deploy/waf/Dockerfile -t possessio-waf .
deploy/waf/smoke.sh                         # real Envoy + possessio-waf, 15 cases
(cd go && go test -tags no_fs_access ./waf)
```

| File | Purpose |
|---|---|
| `Dockerfile` | `scratch` image with the binary only, non-root user, read-only file system |
| `possessio-waf.json` | Initial mode: `{"mode":"monitor"}`. The server re-reads it every 10 s; only this file selects the mode |
| `smoke.sh` | End-to-end test: attacks blocked in enforce, only logged in monitor, proof headers outside CRS, oversize body refused, logs without values, WAF stopped = refusal |

The Envoy filter is in [`deploy/envoy/envoy.yaml`](../envoy/envoy.yaml) (production, internal mTLS to
`waf.internal.example.com:9192`, health check on `/readyz` port 9004), [`deploy/lab/envoy-lab.yaml`](../lab/envoy-lab.yaml)
and [`deploy/lab/bench/envoy-bench.yaml`](../lab/bench/envoy-bench.yaml). What must not change (checked by
`go/waf/envoy_test.go`): filter before `ext_authz`, `failure_mode_allow: false`, `allow_mode_override: false`,
`mutation_rules.disallow_all`, `BUFFERED` body and `preserve_external_request_id: false`.

Promotion to enforce, from the control plane:

```sh
possessio-waf evaluate -state state.json -waf-log waf.log -access-log access.log
# exit 10 = promote: write {"mode":"enforce"} to possessio-waf.json; 11 = new rules, restart the clock
```

`state.json` is `{"mode":"monitor","monitor_since":"2026-11-29T00:00:00Z","rule_set":"coraza-3.8.1+crs-4.25.0+possessio-6"}`
(with `hold_until` after a manual demotion). The criterion is BK-WAF32: 72 h, 10 000 gate-allowed requests from 50
sources, at most 0.1 % that the WAF would have blocked. There is never an automatic demotion.

Virtual patches for the critical flaws of 2026 that CRS lets through:
[`vpatch/catalog-2026.json`](vpatch/catalog-2026.json) (BK-EX60). Pick the entries for the stack behind the edge,
fill `issuedAt`, `expiresAt` and `canary`, sign as `possessio-vpatch/1` and let the updater start them in monitor
(spec/suite/edge-vulnerability-response.md §7).
