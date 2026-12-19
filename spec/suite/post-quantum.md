# Hybrid post-quantum cryptography

**English** · [Português (Brasil)](post-quantum.pt-BR.md)

> Decision [S-0057](adr/S-0057-hybrid-post-quantum.md) (proposed). Rules `BK-PQ01` to `BK-PQ08`, threats ST-730 to ST-739. Code: `go/internal/pqc`.

## 1. Why, and why hybrid

Two pressures meet here. Traffic recorded today can be decrypted once a cryptographically relevant quantum computer exists ("harvest now, decrypt later"), which matters for anything that stays sensitive for years: device history, evidence packages, the audit trail. And public claims that frontier AI models broke RSA or elliptic curves keep circulating. As of this decision none of those claims is verified or peer reviewed; the published AI-assisted results are records with existing methods or attacks on non-deployed candidates, and national agencies answer the rumours by asking for a faster post-quantum migration, not by declaring a break.

The suite therefore uses **hybrid** constructions everywhere it controls both ends: a classical algorithm and a post-quantum one together, so the result stays secure while **either** stands. A break of the elliptic curves alone, or a flaw found in the young post-quantum schemes alone, is not enough. Only standardized constructions are used:

| What | Construction | Standard |
|---|---|---|
| TLS key exchange | `X25519MLKEM768`, `SecP384r1MLKEM1024`, `SecP256r1MLKEM768` | RFC 10024 (ML-KEM, FIPS 203) |
| Signatures of suite artifacts | composite `id-MLDSA65-Ed25519-SHA512` (OID 1.3.6.1.5.5.7.6.48) | RFC 10073 (ML-DSA, FIPS 204) |

## 2. Rules

| Rule | Text |
|---|---|
| BK-PQ01 | A TLS link where both ends are suite components negotiates only a hybrid group and TLS 1.3 (`pqc.Strict`). |
| BK-PQ02 | A signature made by a suite component over a suite artifact is the RFC 10073 composite: `M' = Prefix ‖ Label ‖ len(ctx) ‖ ctx ‖ SHA-512(M)`, ML-DSA-65 over `M'` with context `Label`, Ed25519 over `M'`, both must verify. Each artifact kind has its own `ctx` (domain separation). New keys are always composite. |
| BK-PQ03 | The algorithm is fixed by the type of the configured key, never read from the artifact. A composite key has no code path that accepts an Ed25519-only signature; a key of the wrong length is refused. |
| BK-PQ04 | Anti-downgrade, fail closed. TLS: the negotiated group is checked again after the handshake (`VerifyConnection`), so `GODEBUG=tlsmlkem=0` or a misconfigured list closes the connection instead of falling back. Signatures: a per-stream ratchet; after the first composite checkpoint that verifies, or with `require-hybrid`, an Ed25519-only checkpoint breaks the trail. The ratchet only moves forward. |
| BK-PQ05 | A link to a third party the suite does not control (SIEM, secrets manager, Redis, mail relay, a customer upstream, a commercial gateway calling the gate) offers the hybrid groups first and keeps classical groups so the peer still connects (`pqc.Prefer`). The gate accepts a classical caller only with `POSSESSIO_GATE_TLS_PQ=prefer`, logged at start. |
| BK-PQ06 | Where an external standard has no post-quantum option today (section 4), the suite keeps the classical algorithm, documents the limit here and does not invent a private extension the other side cannot verify. |
| BK-PQ07 | Transition: an existing Ed25519 key keeps verifying what it signed before; components that can create their own key (console) switch to a composite key at the first start; operator keys (telemetry, history) are rotated with the generator of each command, which now writes composite keys only. |
| BK-PQ08 | Legacy-tier sensors (toolchains without ML-KEM) may reach the collector over classical TLS only when the operator lists them explicitly; the exception is visible in the console and in telemetry. Their envelopes, commands and updates still carry composite signatures. (Open; see S-0057.) |

## 3. Inventory

Status: **hybrid** (done in this change), **prefer** (hybrid offered, classical accepted, BK-PQ05), **pending** (planned, not in this change), **limit** (external standard, BK-PQ06).

| Use | Where | Before | Now |
|---|---|---|---|
| Admin and API TLS of telemetry and history (mTLS) | `cmd/possessio-telemetry`, `cmd/possessio-history` | TLS 1.2+, default groups | hybrid, strict |
| Console → telemetry | `cmd/possessio-console` | TLS 1.2+ | hybrid, strict |
| Control-plane sync client | `go/cpsync` | TLS 1.2+ | hybrid, strict |
| Gate `ext_authz` and decision listener, egress, WAF | `go/gate/transport.go` | TLS 1.2+ | hybrid, strict (gate: `prefer` only by configuration) |
| Reference proxy → gate and WAF (`ext_authz`, `ext_proc`), and the rendered edges | `deploy/envoy`, `deploy/hardening/mtls`, `deploy/hardening/spire`, CLI edge renders | Envoy upstream default: TLS 1.2 maximum | hybrid, strict: `tls_params` with TLS 1.3 minimum and maximum and `X25519MLKEM768` on every cluster to the gate or the WAF (Envoy limits upstream TLS to 1.2 unless told otherwise, which a strict gate refuses); nginx sets `proxy_ssl_protocols TLSv1.3` and the hybrid group; Kong offers the hybrid group first. Checked with the pinned Envoy against a strict gate (`X25519MLKEM768` negotiated) |
| Redis, SIEM syslog, Vault, SMTP relay | `go/gate`, `go/telemetry/syslog`, `go/keys`, `go/reonboard` | TLS 1.2+ | prefer |
| Audit trail checkpoints | `go/audit`, `possessio-telemetry` | Ed25519 | hybrid, ratchet |
| Device history: trail, evidence packages, vault access trail | `go/history`, `possessio-history` | Ed25519 | hybrid |
| Console's own trail | `go/console` | Ed25519 | hybrid, automatic key migration, ratchet in the view |
| Edge TLS (devices → reference proxy) | `deploy/envoy`, `deploy/hardening/mtls` | `X25519`, `P-256` | pending: put `X25519MLKEM768` first once the pinned proxy version is validated with it; keep classical groups for older phones (BK-PQ05) |
| Sensor ↔ collector TLS and sensor signatures (envelopes, fence and heal commands, update channel) | `go/sensor` | Ed25519, TLS 1.2+ | pending: the sensor module builds with older toolchains (S-0015 §4) that lack ML-DSA and ML-KEM; needs an embedded ML-DSA and BK-PQ08 |
| Control-plane bundles and delegations (JWS ES256) | `go/cpsync` | ECDSA P-256 | verifier ready: the floor accepts the composite through `signatureAlgs` (S-0064, BK-CA08); pending: the signer in `java/cli` |
| Guard policy bundles, license tokens, `possessio-context` assertion, virtual patches | `go/guard`, `go/license`, `go/server`, `go/waf/vpatch` | ECDSA / Ed25519 | pending, same pattern (composite key, own `ctx`, ratchet) |
| Device-key PKI, step-ca, CRL | `go/pki`, `deploy` | ECDSA | limit: device certificates must be accepted by phones and by the edge; ML-DSA certificates are not yet accepted by mobile TLS stacks. Revisit with RFC 10073 certificates. |
| Keys in KMS/HSM (`go/keys`) | AWS KMS, Vault, software KMS | ECDSA / HMAC | limit/pending: composite signing needs ML-DSA support in the KMS; HMAC-SHA-256 is already quantum-safe at 256-bit keys |
| HMAC, SHA-256, AES-256-GCM, HKDF | cookies, pseudonyms, canaries, vault | symmetric | unchanged: Grover only halves the exponent; 256-bit keys and hashes stay adequate |

## 4. Limits of external standards (BK-PQ06)

| Standard | Why it stays classical | What the suite does |
|---|---|---|
| DPoP proofs from the app (RFC 9449, JOSE) | The registered JOSE algorithms the phones' secure hardware can use are ES256 and friends; Secure Enclave and Android Keystore do not sign with ML-DSA. | DPoP stays ES256 with the key in hardware (ES384 accepted and ML-DSA-65 behind configuration since S-0064, see [crypto-agility.md](crypto-agility.md)); the channel under it is hybrid TLS where the phone supports it. Revisit when JOSE ML-DSA algorithms and hardware support arrive. |
| WebAuthn / passkeys | Authenticators sign with COSE ES256, EdDSA or RS256; no post-quantum COSE algorithm is deployed in authenticators. | Unchanged. The gate's own session and audit around the ceremony are hybrid. |
| App Attest, Key Attestation | Apple and Google sign the attestation chains with classical keys. | Unchanged; verified as before. |
| DBSC | The browser generates the session key (ES256 / RS256). | Unchanged. |
| Commercial API gateways calling the gate | Their TLS stacks may not offer hybrid groups. | `POSSESSIO_GATE_TLS_PQ=prefer` for that caller only, logged (BK-PQ05). |
| Identity provider calling the gate's internal listener (JWKS, device binding) | The pinned Keycloak image does not offer hybrid groups yet. | `POSSESSIO_GATE_INTERNAL_TLS_PQ=prefer` loosens only that listener; `ext_authz` stays strict. The optional Keycloak component sets it (BK-PQ05). |
| Older phones at the edge | Older Android and iOS versions do not offer `X25519MLKEM768`. | The edge offers hybrid first and keeps classical groups; never refuses an old phone for this alone. |

## 5. Threats

| ID | TB | STRIDE | Threat | Mitigation | Rules | P×I | Risk |
|---|---|---|---|---|---|---|---|
| ST-730 | TB3, TB8, TB11 | I | Traffic between suite components is recorded today and decrypted later with a quantum computer | Hybrid key exchange only between components; TLS 1.3 only | BK-PQ01 | 3×4 | High |
| ST-731 | TB3, TB8 | T, I | An on-path attacker or a misconfiguration (`GODEBUG=tlsmlkem=0`, an edited group list) downgrades a component link to a classical group | Post-handshake check of the negotiated group, fail closed | BK-PQ04 | 2×4 | Medium |
| ST-732 | TB8, TB10 | S, T | Someone able to break Ed25519 (quantum computer or a new attack) forges audit checkpoints or evidence packages | Composite signature: ML-DSA-65 must verify too | BK-PQ02 | 2×5 | High |
| ST-733 | TB8 | S, T | A flaw is found in ML-DSA, a scheme with little deployment history | Composite signature: Ed25519 must verify too; the suite does not depend on one scheme | BK-PQ02 | 2×5 | High |
| ST-734 | TB8 | T | An attacker who holds or broke the old Ed25519 key appends classical checkpoints after the migration, or presents a signature with a forged algorithm label | Algorithm bound to the key type; ratchet refuses classical after the first composite; `require-hybrid` for strict readers | BK-PQ03, BK-PQ04 | 3×4 | High |
| ST-735 | TB1 | I | Device traffic to the edge is recorded and decrypted later | Hybrid offered first at the edge once the proxy is validated; older phones keep classical (residual) | BK-PQ05 | 3×3 | Medium |
| ST-736 | TB9 | S | DPoP, WebAuthn, App Attest and DBSC stay classical; a future quantum attacker forges a proof with a device's public key | Out of the suite's control (BK-PQ06); keys are short-lived or hardware-bound; channel under them hybrid | BK-PQ06 | 1×5 | Medium |
| ST-737 | TB10 | I, S | Legacy-tier sensors keep classical TLS to the collector | Explicit per-sensor exception, visible; composite signatures on envelopes (pending) | BK-PQ08 | 2×3 | Medium |
| ST-738 | TB3, TB11 | D | Larger signatures (3373 bytes) and key shares break a size limit on the way: a display cap, a SIEM line limit, a header limit | Signature checked from the full field; trail lines stay far below the 64 KiB and 256 KiB line caps; syslog over TLS | BK-PQ02 | 2×2 | Low |
| ST-739 | TB3 | D | A commercial gateway that cannot do hybrid TLS stops reaching the gate after the upgrade | `POSSESSIO_GATE_TLS_PQ=prefer`, logged at start; upgrade note | BK-PQ05 | 3×2 | Medium |

## 6. Operating

- New keys: `possessio-telemetry gen-audit-key -out FILE` and `possessio-history signkey -out FILE` write composite keys (`MLDSA65-ED25519 PRIVATE KEY`, raw RFC 10073 §4 bytes; the public key in `MLDSA65-ED25519 PUBLIC KEY`). Ed25519 keys already configured keep working until rotated.
- Verifying a trail strictly: `possessio-telemetry verify-audit ... -require-hybrid`.
- Gate behind a commercial gateway without hybrid TLS: `POSSESSIO_GATE_TLS_PQ=prefer`.
- Identity provider without hybrid TLS on the internal listener only: `POSSESSIO_GATE_INTERNAL_TLS_PQ=prefer` (defaults to the value of `POSSESSIO_GATE_TLS_PQ`).
- Every Envoy cluster to the gate or the WAF needs `tls_params` with TLS 1.3 as minimum and maximum and `ecdh_curves: [X25519MLKEM768]`: Envoy caps upstream TLS at 1.2 by default, which a strict gate refuses.
