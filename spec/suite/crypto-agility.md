# P-384 and cryptographic agility

**English** · [Português (Brasil)](crypto-agility.pt-BR.md)

> Decision [S-0064](adr/S-0064-p384-crypto-agility.md) (proposed). Rules `BK-CA01` to `BK-CA08`, threats ST-900 to ST-911 (ST-912 to ST-919 free). Builds on [post-quantum.md](post-quantum.md) (S-0057).

## 1. Why

The NSA advised national security systems to move to post-quantum cryptography ([press release](https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662430/nsa-advises-immediate-transition-to-post-quantum-cryptography-to-protect-nation/)), and a joint ONCD, NSA and CISA statement said that recent cryptographic advances do not present an immediate and widespread threat ([statement](https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662453/joint-statement-from-oncd-nsa-and-cisa-on-recent-advances-in-cryptographic-and/)). Neither names a break of P-256, and no public break, CVE or exploit against P-256 was known when S-0064 was decided. What is fixed: Chrome intends to stop trusting CA keys on ECDSA P-256 from a set date (Chrome Security Team, ["Keeping HTTPS Connections Safe in Chrome"](https://blog.google/security/keeping-https-connections-safe-in-chrome/)); the suite keeps that date as data in `deploy/hardening/check-cert-curves.sh` (`cutoff`). Sites whose certificates chain to such a CA are affected; the leaf key of a site is not.

The suite answers both without betting on the rumour:

- **P-384 where the choice is ours:** DPoP proofs, the CA and server keys of the deployment, enrollment CSRs and control-plane bundles can use P-384 (ES384, SHA-384).
- **Nothing loosened:** ES256 stays accepted, because the Secure Enclave and StrongBox only do P-256 and a P-256 key in hardware protects more than a P-384 key in software.
- **Agility:** the gate and the bundle verification take their algorithm list from configuration, so ML-DSA-65 (DPoP, behind configuration) or the RFC 10073 composite ML-DSA-65 + Ed25519 (bundles) can be switched on without new code, and a list can drop an algorithm when it is broken.

Only open, audited libraries are used: the Go standard library (`crypto/ecdsa`, `crypto/mldsa`), `go/internal/pqc` (S-0057, standard library only), the JDK, CryptoKit, Android Keystore and WebCrypto.

## 2. Rules

| Rule | Text |
|---|---|
| BK-CA01 | DPoP accepts ES384 (P-384, SHA-384, 96-byte signature) next to ES256. The default list of the gate and of the servers is `ES384 ES256`, announced in `WWW-Authenticate: DPoP algs="ES384 ES256"`. |
| BK-CA02 | The curve is fixed by `alg`: ES256 only with a P-256 JWK and SHA-256, ES384 only with a P-384 JWK and SHA-384. A mismatch is `JWK`, a wrong length or hash is `SIGNATURE`. Coordinates must be canonical (32 or 48 bytes). A token bound to a P-384 key is not used with a P-256 proof (`JKT_MISMATCH`). |
| BK-CA03 | The operator sets the list in `dpop.algs` (gate) or the validator builder (servers). An empty list, a repeated or unknown name refuses the start (`DPOP_ALGS`). Dropping ES256 is the operator's step once the telemetry allows it. |
| BK-CA04 | Each gate decision records `dpop_alg`, so the operator sees how many devices still sign ES256 before closing it. |
| BK-CA05 | ML-DSA-65 (`kty: AKP`, `alg: ML-DSA-65`, 1952-byte public key) is accepted only when listed in `dpop.algs`; the proof length limit rises to 12 KiB only then. It is not in the default list: no phone hardware in the inventory below signs with it. |
| BK-CA06 | TLS chains the deployment uses (installer, `POSSESSIO_TLS=files`) are checked by `deploy/hardening/check-cert-curves.sh`: a CA certificate with a P-256 key warns; with `--borda-publica`, which the installer passes for the certificate browsers see, it is refused from the Chrome cutoff (`cutoff` in the script). A private or internal CA (app mTLS, lab) only warns, because the Chrome rule is about CAs the browser trusts. A P-256 leaf warns; an RSA CA under 3072 bits warns. New CAs, server certificates, the SPIRE CA and SVIDs, and the lab PKI are P-384 with SHA-384. |
| BK-CA07 | Enrollment accepts a P-384 CSR signed with ecdsa-with-SHA384 next to P-256 with ecdsa-with-SHA256 (BK-M4). The hash follows the curve; a mix is `BAD_CSR`. The SDKs build both. |
| BK-CA08 | Control-plane bundles take their accepted algorithms from the floor's `signatureAlgs` (default `ES384 ES256`). The key type fixes the algorithm: P-256 signs only ES256, P-384 only ES384, an AKP composite key only `MLDSA65-Ed25519-SHA512` (context `possessio-cp+jws`). The composite enters only through the list; a list with only the composite refuses every classical signature, delegated keys included. |

## 3. Inventory

| Use | Where | Before S-0064 | With S-0064 |
|---|---|---|---|
| DPoP proof validation | `go/server`, `go/gate`, `go/enroll/httpapi`, `java/server` | ES256 | ES384 and ES256 by default, list by configuration, ML-DSA-65 by configuration (Go) |
| DPoP from the SDKs | `web`, `kotlin`, `swift` | ES256 | web: P-384 by default, P-256 by choice with a console warning; Android: P-384 in the TEE by default, P-256 (StrongBox) by choice with a log warning; iOS: Secure Enclave P-256 stays the default (stronger than a software P-384), `SoftwareP384SigningKey` by choice with a documented warning. mTLS keys stay P-256 by default |
| Enrollment CSR | `go/enroll`, SDKs | P-256 + SHA-256 | also P-384 + SHA-384 |
| Lab and installer CA, server certificates | `java/cli` `LabPki`, `deploy/hardening/mtls/lab-ca.sh`, `deploy/container/wizard.sh`, `vault-local.sh`, `tools/edge/validate.sh` | P-256 | P-384 with SHA-384; the sample device and the assertion key stay P-256 |
| SPIRE CA and workload SVIDs | `deploy/hardening/spire` | `ec-p256` | `ec-p384` |
| Operator TLS files | `wizard.sh` with `POSSESSIO_TLS=files` | not checked | `check-cert-curves.sh` (BK-CA06) |
| Control-plane bundles and delegations | `go/cpsync` | ES256 | ES384, ES256, composite by configuration |
| Possessio-Context assertion and KMS keys | `go/server/assertion.go`, `go/keys`, `java/context` | ES256 | pending: depends on the change of the JWKS resolver in `feat/fapi2-conformidade`; follow-up after that merge |
| Edge TLS groups | `deploy/envoy` | `X25519`, `P-256` | pending with S-0057 (hybrid group first) |
| Java bundle signer and verifier | `java/cli` `sync` | ES256 | pending: ES384 and the composite need the JDK ML-DSA support |

## 4. Transition plan

1. **With S-0064:** gates and servers accept ES384 and ES256 and announce both. Telemetry records `dpop_alg`. New CAs and server certificates are P-384. Since the product is not in production, there is no older gate to stay compatible with: the web and Android SDKs start on P-384, and choosing P-256 emits a warning (recorded in S-0064).
2. **iOS:** the Secure Enclave key (P-256) stays the default until Apple's hardware signs with P-384 or ML-DSA; then the iOS default follows.
3. **Before the Chrome cutoff** (`cutoff` in `check-cert-curves.sh`): every CA in the TLS chains served to browsers is P-384 or RSA ≥ 3072. `check-cert-curves.sh --borda-publica` refuses a P-256 CA from that date.
4. **Closing ES256** (only if a break of P-256 is confirmed, or when `dpop_alg` shows no ES256): remove ES256 from `dpop.algs` and from `signatureAlgs`. Devices whose hardware only does P-256 would then need a software key, so this step is a decision of the operator with the numbers in hand, never automatic.

## 5. Limits outside the suite

| What | Who controls it | Algorithms | What the suite does |
|---|---|---|---|
| Secure Enclave (iOS) | Apple | P-256 only | DPoP and mTLS keys stay P-256 in hardware |
| StrongBox (Android) | Google, device makers | P-256 only | P-384 goes to the TEE; StrongBox keeps P-256 |
| Passkeys / WebAuthn | Authenticators | COSE ES256, EdDSA, RS256 | Unchanged; documented |
| App Attest | Apple | P-256 attestation key and chain | Unchanged; verified as before |
| Android Key Attestation | Google | RSA root and EC P-384 root | Both roots pinned in `go/attest`; unchanged |
| DBSC | Browser | ES256 or RS256 | Unchanged |

## 6. Threats

| ID | TB | STRIDE | Threat | Mitigation | Rules | P×I | Risk |
|---|---|---|---|---|---|---|---|
| ST-900 | TB9 | S | A break of P-256 lets an attacker forge DPoP proofs for a device's public key | ES384 accepted; operator list can drop ES256; P-256 keys stay in hardware and short-lived | BK-CA01, BK-CA03 | 1×5 | Medium |
| ST-901 | TB9 | S, T | Algorithm confusion: a proof says ES256 with a P-384 key, or ES384 with a P-256 key, to reach a weaker check | Curve fixed by `alg`, exact lengths, hash by curve | BK-CA02 | 2×4 | Medium |
| ST-902 | TB9 | S | Downgrade across curves: a token bound to a P-384 key is presented with a P-256 proof | `jkt` binding refuses (`JKT_MISMATCH`) | BK-CA02 | 2×4 | Medium |
| ST-903 | TB3 | T | A misconfigured `dpop.algs` (empty, typo, unknown name) silently accepts nothing or something unexpected | Start refused on an invalid list | BK-CA03 | 2×3 | Low |
| ST-904 | TB3 | D | Dropping ES256 too early locks out devices whose hardware only does P-256 (every iPhone with a Secure Enclave key) | `dpop_alg` telemetry; dropping is a manual step of the operator | BK-CA03, BK-CA04 | 3×3 | Medium |
| ST-905 | TB9 | D | Large ML-DSA proofs exhaust memory or header limits | Only behind configuration; 12 KiB limit only then | BK-CA05 | 2×3 | Low |
| ST-906 | TB1 | D | Chrome stops trusting a P-256 CA in the chain from its cutoff and the browser channel breaks | New CAs P-384; the public edge chain check warns before the cutoff and refuses from it | BK-CA06 | 4×4 | Critical |
| ST-907 | TB4 | S | A CSR mixes curve and hash to pass a weaker verification | Hash follows the curve; mix refused | BK-CA07 | 2×4 | Medium |
| ST-908 | TB4 | S, T | A bundle header claims another algorithm than the key type | Algorithm fixed by the key type; length by algorithm | BK-CA08 | 2×5 | High |
| ST-909 | TB4 | S | A classical signature is accepted after the floor moved to the composite | List with only the composite refuses classical keys, delegated ones too | BK-CA08 | 2×5 | High |
| ST-910 | TB4 | S | A composite signature made for another artifact is replayed on a bundle | Own context `possessio-cp+jws` | BK-CA08 | 1×4 | Low |
| ST-911 | TB8 | S | The context assertion and KMS keys stay ES256 until the follow-up | Pending change after `feat/fapi2-conformidade`; keys rotated and short-lived | — | 1×4 | Low |
