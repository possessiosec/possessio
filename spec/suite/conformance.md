# Standards conformance tests (`BK-CF`)

**English** · [Português (Brasil)](conformance.pt-BR.md)

Decision: [S-0039](adr/S-0039-conformance.md). Catalog: [`spec/conformance/clauses.json`](../conformance/clauses.json). Code: `go/conformance/conformance_test.go`.

## 1. Why

The suite implements its own verifiers for DPoP proofs, certificate-bound tokens, JWS and passkey data. Unit tests check what the authors thought of. A conformance catalog checks the other direction: each normative sentence of the standards the suite relies on is listed once, with the level the standard gives it, and the catalog says whether a test proves it, why it does not apply, or why the suite deviates on purpose. A clause that nobody looked at cannot hide, and a deviation cannot be forgotten.

## 2. Catalog (`BK-CF1x`)

| ID | Rule |
| --- | --- |
| BK-CF10 | The catalog is one JSON file with one entry per clause: `id`, `source` (RFC or W3C document), `section`, `level` (`MUST`, `MUST NOT`, `SHOULD`, `SHOULD NOT`), `component`, `status` and, for tested clauses, `text` (the clause in plain words). Unknown fields are refused. |
| BK-CF11 | `status` is `tested`, `not_applicable` or `deviation`. `not_applicable` and `deviation` carry a `reason` of at least 20 characters. A `deviation` names its mitigation and its next step in the reason. |
| BK-CF12 | Every `tested` clause has exactly one check in the test file, and every check has a catalog entry. The test `TestCatalogIsComplete` fails on either gap, so adding a clause without a check, or a check without a clause, breaks the build. |
| BK-CF13 | A check exercises the public API of the component as a caller would, and asserts both sides where the clause allows: the conforming input is accepted and the violating input is refused. Where the standard publishes a test vector (RFC 7638 §3.1, RFC 7636 Appendix B), the check uses it verbatim. |
| BK-CF14 | The checks run in the `go` lane of the automatic verification (`go test ./...`, race and shuffle), so a regression in any covered verifier blocks the branch like any other failing test. |

## 3. Coverage today

| Standard | Tested | Not applicable | Deviation |
| --- | --- | --- | --- |
| RFC 9449 (DPoP) | 15 | 1 | 0 |
| RFC 7515, 7519, 7638, 8725 (JWS, JWT, thumbprint, JWT best practice) | 7 | 0 | 0 |
| RFC 8705 (certificate-bound tokens) | 2 | 1 | 0 |
| RFC 9068 (JWT access tokens) | 0 | 0 | 1 |
| RFC 7636 (PKCE) and WebAuthn Level 3 | 6 | 0 | 0 |
| FAPI 2.0 Security Profile, resource server ([fapi-profile.md](fapi-profile.md)) | 7 | 1 | 1 |
| Open Finance Brasil FAPI-BR v2.2.1 and the FAPI 1.0 Advanced rule it inherits | 4 | 0 | 0 |
| **Total (46)** | **41** | **3** | **2** |

The FAPI 2.0 deviation is the check that the scope covers the resource (§5.3.4 item 4), explained with its next step in [fapi-profile.md §3](fapi-profile.md#3-what-the-gate-does-not-cover). Revocation (item 3) is tested with the identity provider's signals on ([ssf-signals.md](ssf-signals.md)). The RFC 9068 deviation is §4: the access token verifier does not require `typ: at+jwt`, because Keycloak 26 signs access tokens with `typ: JWT`. The token is still pinned by issuer, audience, expiry, the JWKS key and the DPoP or certificate binding. Next step: an opt-in setting that requires `at+jwt` where the identity provider supports it.

## 4. Threats

| ID | Threat | Mitigation | Rules |
| --- | --- | --- | --- |
| ST-349 | A verifier change silently accepts a proof the standard forbids (for example a symmetric `alg`, a second DPoP header, a missing `ath`) | One check per clause, both sides asserted, in the blocking `go` lane | BK-CF12, BK-CF13, BK-CF14 |
| ST-350 | The catalog claims coverage that no test provides | Completeness test in both directions; strict JSON decoding | BK-CF10, BK-CF12 |
| ST-351 | An accepted deviation stays in place after its reason is gone | The reason names the mitigation and next step; deviations are listed in this file and reviewed with each identity provider change | BK-CF11 |

## 5. Next steps

- Extend the catalog to RFC 8471/DBSC session binding and to the WebAuthn attestation formats the suite verifies (`packed`, `apple`, `android-key`).
- Add the opt-in `at+jwt` setting and move RFC9068-4 to `tested`.
- Run the same catalog against the JVM copy kept for the Keycloak extension.
