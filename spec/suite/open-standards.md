# Open standards before single-vendor mechanisms

**English** · [Português (Brasil)](open-standards.pt-BR.md)

> Draft 0.1.0. ADR: [S-0062](adr/S-0062-open-standards.md). Rules `BK-OS01..OS06`, `BK-OS30`. Threats `ST-860..ST-866` (§5). Code: `go/server/clientcert9440.go`, `go/gate` (certificate source), `go/adapter/core`, `java/cli` (`possessio edge render`). Formal model: `formal/PossessioFormal/Suite/Adapter.lean`, `AdapterCode.lean`. Where the two languages differ, English prevails.

## 1. Why

A mechanism only one vendor implements ties every adopter to that vendor. The suite already relies on standards several vendors ship (DPoP, mTLS certificate-bound tokens, WebAuthn, DBSC). This change applies the same rule to the way the edge hands the client certificate to the gate, and records where the suite still depends on one vendor:

1. **How the edge hands the client certificate to the gate.** The default is now RFC 9440 (`Client-Cert`, `Client-Cert-Chain`). Envoy's `x-forwarded-client-cert` (XFCC), used by Envoy, Istio and F5 Distributed Cloud, stays as an optional adapter. A plain PEM header stays for nginx.
2. **The other open standards of this round.** The FAPI 2.0 and Open Finance Brasil resource server profile and the OCSF export to the SIEM are decided in [S-0063](adr/S-0063-fapi-profile.md) ([fapi-profile.md](fapi-profile.md), [telemetry.md](telemetry.md)); this document does not repeat them.

The suggested cloud WAF is Cloudflare, chosen because it ships RFC 9440 natively. Providers stay generic (§5).

## 2. Requirements

### 2.1 Certificate source (`edge.certificateSource`)

| ID | Rule |
|---|---|
| BK-OS01 | The gate reads the client certificate from exactly one source: `rfc9440` (default), `xfcc` or `header`. With no `certificateSource`, a configured `xfccBy` means `xfcc`, a configured `certificateHeader` means `header`, and neither means `rfc9440`. A `certificateSource` that contradicts `xfccBy` or `certificateHeader` is a configuration error (`config.EDGE`). |
| BK-OS02 | Headers of every inactive source are removed before any decision, whatever the caller. Headers of the active source are removed when the caller is not the configured edge. A certificate header is never accepted from anywhere but the edge. |
| BK-OS03 | `Client-Cert` is one RFC 8941 Byte Sequence (`:base64:`, standard alphabet, padding, no parameters, no spaces), one header line, size checked before decoding. `Client-Cert-Chain` is a list of Byte Sequences that excludes the leaf. A chain without a leaf is malformed (RFC 9440 §2.3). An empty member, more than one leaf line, a DER larger than the configured certificate limit or more chain entries than the configured depth are refused before parsing. |
| BK-OS04 | The certificate from any source passes the same checks: chain to the device CA (when configured), algorithms, size, and only then the `x5t#S256` thumbprint. A missing certificate on a route that requires `mtls` is `cert.MISSING`; changing the source never relaxes a route. |
| BK-OS05 | The adapters (Envoy `ext_authz`, nginx, Kong, HTTP callouts) forward to the gate only the active source's headers, and only from the edge. A gateway that receives the certificate out of band writes it in the active format: `Client-Cert` for `rfc9440`, XFCC for `xfcc`, URL-escaped PEM for `header`. |
| BK-OS06 | The Envoy configuration rendered by `possessio edge render` keeps XFCC (`certificateSource: xfcc`) because Envoy has no native RFC 9440 support yet, and removes `client-cert` and `client-cert-chain` sent by clients. The F5 Distributed Cloud manual names XFCC as the optional adapter. A change of source at runtime is logged as needing a restart. |

### 2.2 Cloud WAF

| ID | Rule |
|---|---|
| BK-OS30 | Cloudflare is the suggested default cloud WAF in documents, installer and console. Every provider stays behind the same generic interface, and nothing in the gate depends on a provider. With Cloudflare in front: remove any incoming `Client-Cert` and `Client-Cert-Chain`, then set them from `cf.tls_client_auth.cert_rfc9440` and `cf.tls_client_auth.cert_chain_rfc9440` only when `cert_verified` is true and `cert_revoked` is false; the origin accepts only Cloudflare (authenticated origin pulls) and lists Cloudflare as the gate's edge. |

## 3. Which edge sends what

| Edge | Native RFC 9440 | Source to configure | Note |
|---|---|---|---|
| Cloudflare (mTLS, API Shield) | Yes, Transform Rules fields | `rfc9440` | Rule above (BK-OS30) |
| Envoy, Istio | No ([envoy#45354](https://github.com/envoyproxy/envoy/issues/45354)) | `xfcc` | `SANITIZE_SET` at the first proxy; `FORWARD_ONLY` only behind an authenticated balancer |
| F5 Distributed Cloud | Envoy-style XFCC | `xfcc` | Optional adapter, not a requirement |
| nginx | No (`$ssl_client_escaped_cert`) | `header` | Or a Lua/njs rule that writes `Client-Cert` |
| HAProxy, Traefik | No native field; both can write a header from the certificate | `header` or `rfc9440` through a rule | Must remove the incoming header first |
| Any gateway calling the HTTP callout | Writes whatever the adapter asks | Adapter's `certificateSource` | Same inference as the gate |

## 4. Single-vendor sweep

Every place where the suite depends on one vendor, with the open replacement proposed. Only the first row changes with this ADR; FAPI 2.0 and OCSF come from S-0063.

| Where | Today | Open, multi-vendor option | Status |
|---|---|---|---|
| Certificate from the edge | XFCC (Envoy format) | RFC 9440 | **Done**: default `rfc9440`, XFCC optional |
| SIEM format | JSON, CEF (ArcSight), LEEF (QRadar) | OCSF | S-0063 (`feat/ocsf-siem`) |
| Token profile | RS256, ES256 | FAPI 2.0 and Open Finance Brasil profiles | S-0063 (`feat/fapi2-conformidade`) |
| Cloud WAF | Generic providers, Cloudflare first (S-0052) | Cloudflare suggested (native RFC 9440); others stay | S-0052 already lists Cloudflare first; RFC 9440 rule here (BK-OS30) |
| Cloudflare `Cf-Client-Cert-*` headers | Not used | RFC 9440 fields | Rule: never use the proprietary headers |
| Replay and quota store | Redis image | Valkey (BSD license, same RESP protocol, Linux Foundation) | Proposed: swap the image, no code change |
| Runtime sensor | Tetragon (open source, maintained mainly by one vendor) | Falco as an alternative source; both feed the same event | Proposed |
| Container runtime | Docker in docs and installer | OCI images and Podman as an equal option | Proposed |
| Identity provider | Keycloak extensions | Any OIDC provider for token checks; Keycloak only for the passkey and device-binding extensions | Documented: the gate only needs OIDC and JWKS |
| Anti-bot challenge | Native challenge; Turnstile and reCAPTCHA as optional | Privacy Pass (RFC 9576-9578) as a future issuer-neutral option | Proposed |
| Device attestation | App Attest, Play Integrity | No multi-vendor equivalent on phones; RATS and EAT do not reach consumer devices | Kept: inherent to the platforms |

## 5. Threats

| ID | STRIDE | Threat | Mitigation | Rules | Risk |
|---|---|---|---|---|---|
| ST-860 | S | A client sends its own `Client-Cert` through an edge that does not remove it, and the gate takes it as the edge's | Active-source headers accepted only from the configured edge; the bundled Envoy removes `client-cert` and `client-cert-chain`; Cloudflare rule removes before setting; origin accepts only the edge | BK-OS02, BK-OS06, BK-OS30 | High |
| ST-861 | S, T | Two sources active at once, one of them forged | Exactly one source; inactive-source headers removed for every caller; conflicting configuration refused | BK-OS01, BK-OS02 | Medium |
| ST-862 | T | Parser differential: the edge and the gate read a different certificate from the same Byte Sequence (spaces, parameters, URL-safe alphabet, missing padding, several lines) | Strict RFC 8941 parsing, one line, standard alphabet with padding, no parameters; fuzzed | BK-OS03 | Medium |
| ST-863 | D | Oversized or deep `Client-Cert-Chain` to exhaust the gate | Text size before decoding, DER size limit, member count limited by depth | BK-OS03 | Low |
| ST-864 | S | A chain sent without a leaf, or two leaves, to confuse the binding | Chain without leaf is malformed; more than one leaf line refused | BK-OS03 | Low |
| ST-865 | S | The cloud WAF forwards a certificate it did not verify or that is revoked | Set the headers only when `cert_verified` and not `cert_revoked`; gate checks the chain again to the device CA | BK-OS04, BK-OS30 | Medium |
| ST-866 | E | Changing the source turns certificate-bound routes into token-only routes | A missing certificate on an `mtls` route is `cert.MISSING`; the change fails closed and needs a restart | BK-OS04, BK-OS06 | Low |

## 6. Formal model and tests

- Lean: `Suite/Adapter.lean` proves that a certificate header of another source never reaches the gate (`other_source_never_reaches_gate`, `other_source_stripped`) and that a certificate header reaches the gate only from the edge and only in the active set (`cert_header_only_from_edge`). `Suite/AdapterCode.lean` binds the Go adapter to the model through recorded observations (`cert_family_stripped_unless_kept`), with mutants for "other source kept".
- Contract cases: 137 gate cases (33 RFC 9440 device certificate cases), gate configuration cases for the source (7).
- Go: `gate/clientcert9440_test.go` (policy, removal, configuration, fuzz), `adapter/core/core_test.go`, `adapter/envoy/extauthz_test.go`; `java/cli` golden files for Envoy, nginx and F5 XC.
