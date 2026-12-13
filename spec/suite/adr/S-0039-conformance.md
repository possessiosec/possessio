# S-0039 · Standards conformance catalog with one test per clause

**English** · [Português (Brasil)](S-0039-conformance.pt-BR.md)

- Status: **proposed** 2026-11-29 (the maintainer chose to bring the Kanon method from Basanos to the suite: norms as oracle, wired into the automatic verification); awaiting the maintainer's acceptance
- Context: the suite verifies DPoP proofs, certificate-bound tokens, JWS and passkey data with its own Go code. Unit tests cover what the authors thought of; nothing listed which normative sentences of RFC 9449, 8705, 7515, 7519, 7638, 8725, 9068, 7636 and WebAuthn Level 3 are proven, which do not apply and where the suite deviates.
- Decision: [conformance.md](../conformance.md), `BK-CF10..CF14`. (1) One strict JSON catalog, one entry per clause, status `tested`, `not_applicable` or `deviation`, with a reason for the last two; (2) one check per tested clause, through the public API, both sides asserted, published test vectors used verbatim; (3) a completeness test fails on a clause without a check or a check without a clause; (4) it runs in the existing blocking `go` lane, no new lane.
- Rejected alternatives: running an external conformance suite (none covers the gate's DPoP and binding rules; network and maintenance dependency); generating checks from the RFC text (fragile, still needs a human per clause); free-form comments in the existing unit tests (no completeness check, deviations get lost).
- Consequences: 33 clauses today, 30 tested, 2 not applicable, 1 deviation (RFC 9068 §4 `typ: at+jwt`, because Keycloak 26 signs access tokens with `typ: JWT`; follow-up is an opt-in setting). Threats ST-349..ST-351.
- Residual risk: the catalog is only as complete as the clauses someone wrote down; a clause missing from the catalog is not checked (ST-350 covers only false claims, not omissions).
