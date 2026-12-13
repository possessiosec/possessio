# CLI: `possessio init` and `possessio doctor`

**English** · [Português (Brasil)](cli.pt-BR.md)

> Draft 0.1.0 · 2026-11-27 · first implementation in [`java/cli`](../../java/cli/README.md) (`init --profile lab`, passive `doctor`, `sync`, `edge render`); the rest is specification only, see [docs/roadmap.md](../../docs/roadmap.md). Decision: [S-0007](adr/S-0007-cli-safe-defaults.md).

## 1. Why

Most failed adoptions of mTLS and DPoP are configuration mistakes, not cryptography: a CRL the edge silently rejects, a forwarded header nobody strips, `htu` built from an internal host, a proxy that fails open on timeout. The CLI makes the correct configuration the easy one (`init`) and makes the mistakes visible (`doctor`).

## 2. `possessio init` (`BK-L1x`)

| ID | Rule |
|---|---|
| BK-L10 | `possessio init --profile lab` generates a Docker Compose file with the gate, Redis, PostgreSQL, Keycloak with `possessio-keycloak`, step-ca with two intermediates, Envoy in layout L1, a sample legacy API and a sample web app, plus a sample mobile app configuration. |
| BK-L11 | `--profile production` generates Helm values or Compose files that reference external secrets and an HSM/KMS, never generated keys. It refuses to proceed without a KMS reference for the CA and the assertion key. |
| BK-L12 | Lab keys and certificates are generated locally, labelled `LAB` in the subject, valid at most 30 days, and refused by the gate when started with `--profile production`. |
| BK-L13 | Every generated route starts in `enforce`; `init --adopt <url>` generates a route in `monitor` with an owner prompt and an expiry of 14 days (BK-X4). |
| BK-L14 | Generated files contain no secrets in plain text; they reference a secret store or a local `.env` excluded from Git, and `init` adds the exclusion. |
| BK-L15 | `--layout l1|l2|l3` selects the load balancer layout; L2 and L3 generate the hop mTLS between the balancer and the proxy. |

### Wizard

`possessio init` without flags runs an interactive wizard. It asks about what exists first, shows the recommended architecture second, and only then generates the integration.

| ID | Rule |
|---|---|
| BK-L16 | The wizard asks, in order: is there a CDN or cloud WAF in front (Cloudflare, CloudFront, other, none)? A load balancer (nginx, HAProxy, cloud L4, cloud L7, F5 or similar, none) and where it terminates TLS? An API gateway (Kong, commercial, none)? An IdP (Keycloak, hosted, none)? A CA for devices? Which hosts and routes to protect, and whether a web app with cookie sessions is in scope. Every answer has "I don't know", which makes `doctor` probe it later. |
| BK-L17 | Before generating anything, the wizard shows the **recommended architecture** for the answers (diagram in the terminal and in a generated `ARCHITECTURE.md`) and the **difference** to what it will build on the existing stack: each deviation from the reference, its risk (threat IDs) and the rule that compensates. The operator confirms explicitly. |
| BK-L18 | With no existing proxy, the wizard deploys Envoy as the proxy (reference, BK-E49). With an existing nginx, Kong or gateway, it generates the adapter for it and keeps the existing component, unless the operator chooses to put Envoy behind it. |
| BK-L19 | With a third-party CDN in front, the wizard recommends layout L4a (device mTLS host not proxied) and generates L4b or L4c only on explicit choice, with the warnings of BK-E48. |
| BK-L33 | For every route in `monitor` or `off`, the wizard asks the owner and the expiry (default 14 days, maximum 30) and writes both to the configuration (S-0003). |

### Discovery

What the wizard can find out by itself, so that the operator confirms instead of guessing. Discovery is read-only and runs only against hosts the operator listed; active steps reuse the rules of `doctor --probe` (BK-L22, BK-L23).

| ID | Rule |
|---|---|
| BK-L27 | **Backend verification.** For each backend, the wizard sends a request through a lab gate with a valid assertion, one with a tampered signature and one replayed. If the backend refuses the bad ones, it verifies. If it does not, the wizard offers the verifier library for the detected stack, and only then the plain-header exception of BK-X14, with the risk (ST-02) shown and an explicit confirmation. |
| BK-L28 | **Edge and TLS.** From DNS and a TLS handshake to each public host it detects a third-party CDN (certificate issuer, `server` and `via` headers, known IP ranges), whether TLS ends before the origin, whether a client certificate is requested, and the CA names the edge advertises. A mismatch with the operator's answers is shown before generating (BK-L26). |
| BK-L29 | **Gateway and latency.** It identifies the API gateway or proxy in the path (response headers, admin endpoints the operator supplies) and measures round-trip latency from the gateway's zone to a test gate. The default integration is the gate called over HTTP or gRPC (profile B); the embedded profile C is offered only when the measured p99 exceeds the route's latency budget. |
| BK-L30 | **Existing PKI.** With operator-supplied endpoints or credentials it detects a corporate CA (Microsoft AD CS, EJBCA, a cloud private CA) and HSM or KMS (PKCS#11 module, cloud KMS) and offers the matching adapter instead of a packaged step-ca. Detection never reads or exports a private key. |
| BK-L31 | **IdP.** From the issuer's discovery document it reads `dpop_signing_alg_values_supported`, `tls_client_certificate_bound_access_tokens` and the token endpoint auth methods, and tells whether the IdP can bind DPoP, needs `possessio-keycloak`, or needs binding at the gate only. |
| BK-L32 | Discovery output is saved with the answers in `possessio.yaml` (with timestamps), never with secrets, and `doctor` reruns it to detect drift. |
| BK-L26 | The wizard's answers are saved to `possessio.yaml`; `init --from possessio.yaml` replays them non-interactively for CI. `doctor` compares the real stack with the declared answers and reports a mismatch (for example, declared L4 balancer that actually terminates TLS). |

### `possessio edge render` (edge TLS terminator)

| ID | Rule |
|---|---|
| BK-L46 | `possessio edge render --target envoy\|nginx\|kong\|f5xc` generates the edge terminator from the routes and the `edge` section of `possessio.yaml`: mTLS with the device CA and the CRL, the client certificate required at the handshake for hosts whose every route is `dpop+device+mtls` and per route where the edge supports it, removal of forged identity headers, trusted XFCC or certificate header written only by the edge, and the link to the gate adapter over mTLS ([adapters.md](adapters.md)). |
| BK-L47 | The generated configuration fails closed: an error or timeout reaching the gate is a 503, never an allow; the Envoy output passes the `doctor` adapter checks (BK-L21). |
| BK-L48 | `render` refuses a local `pki.crl` with an Issuing Distribution Point (the published CRL comes from `possessio-crl`) and a certificate header name reserved for identity (`possessio-*`, `x-possessio-*`, `x-forwarded-client-cert`). |
| BK-L49 | Where an edge cannot express something (F5 XC objects to upload, CRL support, per-route certificate in Kong), `render` writes it down in the output instead of skipping it silently. |

## 3. `possessio doctor` (`BK-L2x`)

| ID | Rule |
|---|---|
| BK-L20 | `doctor` reads the configuration and checks, without changing anything: CRL present, signed, without IDP, `nextUpdate` in the future; intermediates in overlap; the client chain includes the intermediate; certificate and key expiries against the inventory (BK-A41); NTP drift on every reachable component. |
| BK-L21 | It checks the failure behavior of each adapter (for example, Envoy `ext_authz` with `failure_mode_allow: false`, timeouts that deny) and flags any setting that fails open. |
| BK-L22 | Active probes run only against hosts listed in the configuration and only with `--probe`: a request with a forged `x-forwarded-client-cert`, `Possessio-Context` and `X-Possessio-User` from outside (must be stripped or refused); a `Bearer` with a `cnf.jkt` token from a lab key (must be refused); a request to the backend bypassing the proxy (must not connect); a non-public `Host` (must be refused). |
| BK-L23 | Probes use lab keys only, never production credentials, and mark every request with a `Possessio-Doctor` header and request id so that operators can recognize them in logs. |
| BK-L24 | Mode report: every route with its mode, owner and days to expiry; `monitor` routes with their would-deny rate from telemetry. |
| BK-L25 | Output is human-readable and JSON (`--json`), with a non-zero exit code on any failed check, for CI. No output contains tokens, proofs, cookies or private keys. |

## 4. Versions and updates

The wizard installs the most recent stable versions, but production never runs "latest": it runs exactly what was verified and recorded.

| ID | Rule |
|---|---|
| BK-L40 | `init` resolves the latest stable version of each component (suite images, Envoy, Keycloak, step-ca, Redis, PostgreSQL) from a signed release channel: the suite's signed index, and each publisher's signed images. Pre-releases only with `--channel preview`, never in the production profile. |
| BK-L41 | Before using a version it verifies the signature (cosign), the SLSA provenance and the SBOM, and runs the SCA scan; a known critical CVE without a fixed version blocks it and the wizard proposes the previous verified version. |
| BK-L42 | The result is pinned by digest in `possessio.lock` (component, version, digest, signer identity, SBOM digest, verification time), committed with the configuration. Generated manifests reference only digests from the lock; production never uses a moving tag (BK-H21). |
| BK-L43 | `possessio upgrade` and `doctor` report new versions and CVEs affecting the lock and generate the change (new lock and manifests) for review as a branch, patch or pull request. Nothing is applied in place: a change reaches traffic only through the controlled rollout of [continuous-update.md](continuous-update.md) (green stack, canary, metric gates, automatic rollback), with the optional human brake per environment (off by default, BK-U33). |
| BK-L44 | The release index is signed metadata with expiry and monotonically increasing versions (TUF-style), so a stale or rolled-back index is detected; the CLI refuses a version older than the one in the lock unless `--allow-downgrade` is given with a reason, which is recorded. |
| BK-L45 | Offline and air-gapped mode: `init` and `upgrade` take an internal mirror (OCI registry and index mirror) and a bundle produced by `possessio mirror` on a connected machine; signatures and provenance are verified the same way, with the trust roots shipped in the bundle and checked against the lock. |

## 5. Acceptance criteria

1. `init --profile lab` then `docker compose up` gives a working stack where the sample app calls the sample legacy API through the gate (BK-L10).
2. `init --profile production` without a KMS reference stops with an error (BK-L11).
3. The gate in production refuses a `LAB` certificate (BK-L12).
4. `doctor` reports a CRL with IDP, an adapter with `failure_mode_allow: true` and a stripped-header failure as errors (BK-L20..L22).
5. `doctor --probe` touches no host outside the configuration (BK-L22).
6. A generated production stack references only digests from `possessio.lock` (BK-L42).
7. `upgrade` with a new version produces a reviewable change and does not touch the running stack (BK-L43).
8. A rolled-back release index is refused (BK-L44).
9. `init` works from a mirror with no internet access (BK-L45).
10. `edge render` for Envoy and nginx produces files that `envoy --mode validate` and `nginx -t` accept, and refuses a CRL with IDP (BK-L46, BK-L48).
