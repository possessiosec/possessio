# Possessio server side (`go/`)

**English** · [Português (Brasil)](README.pt-BR.md)

The server side of the suite ([S-0015](../spec/suite/adr/S-0015-implementation-languages.md)): `possessio-server`
(the DPoP proof validator, the token and device binding, the access token verifier with JWKS, the
`Possessio-Context` signer, XFCC), `possessio-gate` and the modules around it. What the gate does not do yet is
listed at the end of this page.

| Path | What |
|---|---|
| `jsonstrict/` | Strict JSON parser for security input. `encoding/json` is never used on untrusted input (S-0015 §9) |
| `reonboard/` | Passkey re-onboarding and the `paranoia` posture (S-0018, [reonboard.md](../spec/suite/reonboard.md) §12): posture, onboarding and passkey endpoints, session binding, correlation, signals, SMTP relay; `reonboard/webauthn` is the project's own WebAuthn verifier. Standard library and `jsonstrict` only; `go test ./reonboard/...` runs the 46 cases of `spec/contract/reonboard-cases.json`. `reonboard/gatehost` wires it into the gate as the `gate.BrowserFlow` of routes `require: reonboard`: browser DBSC registration and refresh at `/.possessio/dbsc/*`, the HTTP client to the legacy app for login and logout, posture and device policy from the bundle (`gatehost.Apply`), diversion to the deception zone, and the challenge-to-S5 mapping; its tests run the Envoy `ext_authz` path end to end |
| `server/` | `possessio-server` (validator, bindings, token, JWKS, assertion, XFCC, mode rule) |
| `flow/` | Learned path signal (S-0030): learns the predecessors of each action from allowed traffic and returns a risk level when an action arrives without them. No third-party dependency; the gate runs it in `monitor` when `possessio-gate.json` has a `flow` block (it only records, the decision never changes) |
| `cmd/possessio-flow` | `learn` and `score` over a JSON access log, outside the request path |
| `server/clientcert.go` | Device certificate policy (S-0028, BK-EX10..EX16): size before parsing, algorithm and extension limits, chain only to the device CA in `POSSESSIO_GATE_DEVICE_CA_FILE`. Fuzz targets in `server/fuzz_test.go` and `gate/fuzz_test.go` (`tools/ci/fuzz.sh`) |
| `gate/` | Minimal gate: the BK-E21 decision order, `possessio-gate.json` (routes `dpop`, `dpop+device`, `dpop+device+mtls`, and `reonboard` for the browser of a legacy app through `Options.Browser`, `gate/browser.go`; modes), Envoy `ext_authz` v3 over gRPC, Redis replay cache (own RESP client), PostgreSQL registry read side with a 30 s cache |
| `guard/` | `possessio-guard` (S-0014): contracts per route, refusal of ambiguous input, signed virtual patches, signed policy bundle verifier, and `GateExtension` for the gate. Canonical bytes and digests are pinned by reference vectors. Authoring tools (learner, OpenAPI importer, promoter, patch lifecycle, release binding) live in the guard authoring module |
| `dbsc/` | `possessio-dbsc` (BK-D1..D9): registration, refresh, bound short cookie, authorization, revocation, and `GateModule` for routes `require: dbsc` |
| `adapter/` | Gateway adapters over one translation core (S-0023): `core` (translate, strip forged identity, never decide), `envoy` (`ext_authz` v3 gRPC, moved from `gate/`), `httpapi` (`/v1/check`, `/v1/authz`, `/v1/auth-request`), `internalapi` (the internal listener: `/v1/jwks`, `/v1/device-binding`). Answers of the gate in place of the backend (`respond`) carry every `Set-Cookie` and their own content type through Envoy gRPC and `http_service` (which now also passes the request body); `/v1/check` lists them in `response.cookies`; nginx `auth_request` cannot carry them and fails closed with `unavailable.REONBOARD_ADAPTER`. See [`spec/suite/adapters.md`](../spec/suite/adapters.md) |
| `pki/` | `possessio-pki` (S-0025): `BuildCRL` (the `possessio-crl`, CRL without IDP), `InspectCRL`, device profile, CSR, `CheckedIssuer`, step-ca client and configuration, overlap, inventory and revocation window. `tbsCertList` pinned byte for byte by reference vectors; keys through `crypto.Signer` (KMS), no cgo. `pki/pkitest` is the test PKI |
| `enroll/` | `possessio-enroll` (S-0025): enrollment and single writer of the registry, in memory and in PostgreSQL, readers with a 60 s cache, and attestation of the mTLS key after enrollment (`pending_attestation`) |
| `attest/` | Server-side platform attestation (S-0050, BK-B14..B19): App Attest and Key Attestation, strict CBOR and DER, Apple and Google roots pinned by SHA-256, single-use challenges. `enroll.PlatformAttestation` plugs it into enrollment. Standard library only |
| `internal/der/` | Strict DER encoder and reader for PKI and enrollment |
| `pcontext/` | `Possessio-Context` verifier for backends (BK-X11), and `CheckBinding` for the query and body hashes (BK-RY12) |
| `relay/`, `cmd/possessio-relay` | `possessio-relay` ([relay.md](../spec/suite/relay.md)): second hop in front of each legacy application; forwards only a request with a gate mark bound to it and strips the mark; `observe` and `block` |
| `keys/` | Pluggable assertion key (BK-H40): `Signer` in a file (lab only), AWS KMS (own SigV4) or Vault Transit, referenced by `POSSESSIO_GATE_ASSERTION_KEY`; `ReadSecret` for mounted secret files (BK-H41). Standard library only |
| `challenge/` | Anti-bot challenge of the gate (S-0032, BK-CH*): native HMAC-signed SHA-256 proof of work bound to the DPoP key or peer address, short pass, posture from the configuration or the `possessio-l7` runtime layer, optional Turnstile and reCAPTCHA v3 falling back to native, and the risk score (S-0033, BK-RS*: TLS fingerprint from the edge, address lists, rhythm per subject, optional browser score only recorded) that extends the challenge to one client and raises the difficulty; wired into `gate/` and `cmd/possessio-gate`. See [`spec/suite/challenge.md`](../spec/suite/challenge.md) and [`spec/suite/bot-score.md`](../spec/suite/bot-score.md) |
| `cpsync/` | Control plane sync (BK-R10..R17): bundle verifier, mTLS pull, atomic store, runner that applies the policy in the running gate, hash-chained change log, aggregated upstream telemetry, CRL extension; wired into `cmd/possessio-gate` behind `POSSESSIO_SYNC_CONFIG` (off by default) |
| `audit/` | Tamper-evident audit trail (S-0019, BK-T40..T44): the gate decision log's hash chain, Ed25519 checkpoints, segments and retention |
| `telemetry/` | One event `possessio.telemetry/1`, allowlist and HMAC pseudonyms, non-blocking bus; `syslog/` (RFC 5424 in JSON, CEF, LEEF over TLS, TCP, UDP, with spool), `panel/` (SIEM destination API), `ingest/` (Tetragon, Coraza, collector, gate log), `source/` (gate, guard, deceive), `secretref/` |
| `cmd/possessio-telemetry` | The telemetry process: `run`, `verify-audit`, `gen-audit-key` ([docs/telemetry.md](../docs/telemetry.md)) |
| `cmd/contract-adapter` | Adapter for the neutral runner (`bun tools/contract/run.ts -- go/build/contract-adapter`) |
| `cmd/possessio-gate` | The gate process, environment variables in [`gate/README.md`](gate/README.md) Â§7; the production profile (S-0011) requires mTLS on `ext_authz`, Redis (`rediss://`, ACL user) and PostgreSQL (`verify-full`), secrets from `*_FILE` and a KMS key. `possessio-gate healthcheck` for the shell-less image |
| `waf/`, `cmd/possessio-waf` | `possessio-waf` (S-0021): Coraza with OWASP CRS as an Envoy `ext_proc` server before the gate, and the readiness evaluator (`monitor` to `enforce` after 3 days). Build and test with `-tags no_fs_access` |
| `l7/`, `cmd/possessio-l7`, `cmd/possessio-l7lab` | Layer 7 DoS limits (S-0029): `normal` and `paranoia` profiles rendered into the Envoy YAML blocks, the drift check, and the posture runtime layer; `possessio-l7lab` is the load lab (slow legacy, ext_authz stub, load generator, report) |
| `egress/`, `cmd/possessio-egress` | `possessio-egress` (S-0038): per-account output guard, an Envoy `ext_proc` server after the gate that records another account's canary or owner field in a covered response and, once promoted, blocks it and quarantines the holder |
| `cmd/possessio-bench`, `cmd/possessio-microbench` | Gate measurement tools (lab only; they write their own test keys) |

```bash
cd go
go test ./...
go build -o build/contract-adapter ./cmd/contract-adapter && (cd .. && bun tools/contract/run.ts -- go/build/contract-adapter)
CGO_ENABLED=0 go build -trimpath -ldflags='-s -w' -o build/possessio-gate ./cmd/possessio-gate
```

The gate passes the 131 cases of `spec/contract/gate-cases.json`, writes the hash-chained decision log, and takes
proof modules (`dbsc`, `step-up`) and decision extensions (guard) through `gate.Options` (`gate/spi.go`). In the
production profile (S-0011) `cmd/possessio-gate` serves the `ext_authz` and decision listeners of the adapters over
mTLS with callers by verified SAN, and opens Redis and PostgreSQL over mTLS; the assertion key is behind `keys/` (AWS
KMS, Vault Transit; PKCS#11 needs cgo and is refused). Not done yet (see [`gate/README.md`](gate/README.md)
§7): the stateless nonce service, the step-up module and wiring guard bundles and DBSC stores into `cmd/possessio-gate`.
The gate also serves the internal listener (`/v1/jwks` and `/v1/device-binding` for `possessio-keycloak`) and rereads
its configuration while running. The runtime dependencies are only in `gate/`: gRPC, the Envoy API and pgx;
`jsonstrict/` and `server/` use the standard library only.

Strict choices worth knowing: invalid UTF-8 inside a JOSE part is refused, never replaced with U+FFFD; an RSA JWKS
key with an exponent above 2^31−1 is ignored. Both still need a contract case of their own.
