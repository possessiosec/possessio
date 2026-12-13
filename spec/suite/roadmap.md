# Roadmap

**English** · [Português (Brasil)](roadmap.pt-BR.md)

> Draft 0.1.0 · 2026-11-27 · the plan as written before implementation; what exists today is in [docs/roadmap.md](../../docs/roadmap.md). Order comes from dependencies and from risk: the parts that make every later part safe come first. Sizes are relative estimates (S ≈ 1 to 2 weeks, M ≈ 3 to 5, L ≈ 6 to 10, for one maintainer with agent support), **not commitments**.

## At a glance

```mermaid
flowchart LR
    M0["M0 · Contract and core<br/>modes, assertion, verifier"] --> M1["M1 · Gate + Envoy<br/>existing API, DPoP"]
    M1 --> M2["M2 · Enrollment + PKI<br/>device mTLS"]
    M1 --> M3["M3 · Keycloak extensions"]
    M2 --> M4["M4 · Wizard, discovery,<br/>adapters, layouts L2–L4"]
    M3 --> M4
    M3 --> M5["M5 · Passkey"]
    M4 --> M6["M6 · DBSC for legacy web"]
    M5 --> M6
    M4 --> M7["M7 · Commercial adapters<br/>and console"]
    M4 --> M8["M8 · Continuous update<br/>canary and rollback"]
    M8 --> R
    M4 --> M9["M9 · Deceive (optional)<br/>after legal and SOC sign-off"]
    M4 --> M10["M10 · Guard: contracts<br/>and virtual patches"]
    M7 --> M10
    M10 --> M11["M11 · Guard: flow tokens<br/>and budgets"]
    M10 --> M12["M12 · Host sensor<br/>(optional)"]
    M12 --> M13["M13 · Fence: firewall<br/>block from the panel"]
    M4 --> M15["M15 · Telemetry and audit<br/>SIEM over syslog"]
    M5 --> M14["M14 · Passkey re-onboarding<br/>and paranoia posture (optional)"]
    M6 --> M14
    M10 --> M14
    M6 --> R["1.0 of the suite"]
    M7 --> R
```

Each milestone ends with a release that someone can adopt on its own. A milestone is done only when its exit criteria pass; dates move, criteria do not.

## Milestones

| # | Scope | Requirements | Size | Exit criteria |
|---|---|---|---|---|
| M0 | Extend the contract suite (modes, anti-downgrade, assertion, header stripping, timeout); modes and assertion signer in `possessio-server`; `possessio-context` verifier for JVM and Kotlin first | BK-X1..X22, BK-X30 | M | Contract cases written before code; JVM server passes; verifier rejects tampered, expired, replayed and wrong-path assertions; formal model updated for the mode rule |
| M1 | `possessio-gate` with `ext_authz` and HTTP check API; Envoy reference config (layout L1, profile A and D); Redis and PostgreSQL (read side of the registry); `init --profile lab` minimal; `doctor` passive checks | BK-E10..E23, BK-E44..E47, BK-E49, BK-L10..L14, BK-L20, BK-L21, BK-L25, BK-H10..H23 | L | Images signed, rootless, by digest from the first release (BK-H10..H23); sample legacy API protected with DPoP in `monitor` then `enforce` without code change; Redis down → 503, nothing reaches the backend; two gate instances share `jti`; `doctor` flags `failure_mode_allow: true` |
| M2 | `possessio-enroll`, registry write side and audit; `possessio-pki` with step-ca, two device intermediates, separate infrastructure CA, CRL without IDP (native or `possessio-crl`); inventory and 60/30/7 alarms | BK-A10..A15, BK-A20..A26, BK-A30..A33, BK-A40..A42 | L | Enrollment with real attestation on a physical device; CRL loaded by Envoy (BoringSSL) without IDP; rotation rehearsal from I1 to I2 breaks no device; gate cannot change device state |
| M3 | `possessio-keycloak`: X.509 lookup from signed edge assertion, device-binding client policy, revocation events | BK-I10..I14, BK-I20..I25, BK-I40..I45, BK-I50, BK-I51 | M | Forged `x-ssl-client-cert` never yields a certificate-bound token; unknown key gets enrollment scope only; revocation ends Keycloak sessions; tested on the two latest Keycloak 26.x |
| M4 | Wizard and discovery; nginx and Kong adapters; layouts L2, L3, L4 (CDN); `doctor --probe`; `possessio.yaml` replay; versions resolved from a signed channel, `possessio.lock`, `upgrade`, offline mirror | BK-L15..L19, BK-L22..L24, BK-L26..L33, BK-E30, BK-E32, BK-E33, BK-E40..E43, BK-E48, BK-L40..L45 | L | Wizard shows recommended vs. actual before generating; discovery detects a backend that does not verify and a CDN in front; every adapter passes the contract; probes touch only configured hosts |
| M5 | `possessio-passkey`: Keycloak authenticator bound to `dpop_jkt`, step-up at the gate for legacy routes, registration with step-up and notification | BK-W10..W30, BK-I30..I33 | M | Code redeemed with another key refused; step-up assertion reused for another operation refused; synced passkey on a new device lands in enrollment scope |
| M6 | `possessio-dbsc` terminated at the gate for legacy web apps; unsupported-browser page; telemetry | BK-D10..D42 | M | Copied session cookie stops working after the short cookie expires; never-bound session counted in `monitor`; logout revokes the DBSC session; draft version pinned |
| M7 | Commercial repository: adapters for commercial API gateways (HTTP profile B first), console (rollout dashboards, inventory, mode workflow with approvals); other IdP adapters as capabilities allow; Spanish and Chinese docs; in the open repository, the control plane sync protocol with its local floor (BK-R10..R17), which the console also uses | BK-E31, S-0008 , BK-R10..R17 | L | Commercial adapters pass the open contract and contain no validation logic; console changes modes only through the audited path |
| M8 | `possessio-updater`: weekly verified candidate, green stack, synthetic-device smoke, canary with metric gates (Argo Rollouts, Flagger or Envoy weights), observation and automatic rollback, three good versions, freezes, human brake per environment | BK-U10..U51 | L | Bad signature or critical CVE discarded; 5xx regression at 5 % rolls back with an incident; production promotes to 100 % automatically by default, and waits at the configured step when the brake is on; rollback to a version with a critical CVE refused; incompatible migration refused |
| M9 | `possessio-deceive` (optional, after 1.0 is possible): diversion at the gate on high-confidence signals, isolated ephemeral zone, schema learning from OpenAPI or `monitor`, seeded synthetic data with canaries, adaptive stage machine, cost breaker, metrics and SIEM export | BK-V10..V42 | M | Off by default; `monitor` diverts nothing and promotes to `enforce` only when readiness holds (BK-V16); zone has no route to production; held-connection cap protects real traffic; content review shows no hack-back instruction; zero false positives in the pilot |
| M10 | `possessio-guard` contracts and virtual patches (optional, does not block 1.0): OpenAPI import and `possessio-guard.yaml`, compiler with RE2 and CEL cost check, ambiguity refusal with original bytes forwarded, Envoy `ext_proc` for buffered bodies, restrict-only patches with evidence, regression corpus, automatic demotion and expiry, release manifest binding, learning as proposals, SARIF and pentest JSON import, optional Coraza/CRS in front | BK-G10..G15, BK-G20..G24, BK-G30..G35, BK-G40, BK-G50..G52, BK-G60..G66, BK-G70, BK-G71, BK-G80..G82, BK-G90..G92 | L | Tests GT-01..GT-21 and GT-25 written first and green; differential corpus fully refused; no raw value in logs; a pilot route runs `monitor` then `enforce` with zero legitimate refusals over the window; patch from a real finding goes from evidence to `enforce` with human signature only; widening with one signature refused by the gate; a learned tightening is promoted automatically only when readiness holds and is demoted by itself on a refusal spike (GT-25) |
| M11 | `possessio-guard` flow and budgets: declared operation graphs, single-use transition tokens bound to session or `jkt`, object and next action; idempotent retries; step-up per transition; per-identity budgets including distinct objects per window | BK-F10, BK-F12..F14, BK-F20..F22 | M | Tests GT-22..GT-24 green; parallel tabs and deep links work; the gate never replays an irreversible step |
| M12 | `possessio-sensor` (optional, does not block 1.0): static Go binary in three tiers, discovery, log tailing with redaction, FIM with Merkle root, web executable inventory and file → route map, signed hash-chained envelopes over outbound mTLS, code indicators on the host by default (mode B) with automatic, recorded fallback to the collector (mode A), collector with chain checks and silence alarm, signed updates | BK-N1, BK-N10..N91 | M | Tests NT-01..NT-26 green; three tiers built in CI; one pilot host per tier reports for two weeks with no alarm caused by the sensor |
| M13 | `possessio-fence` (optional): signed pulled commands, fixed scope, simulation with plan hash, commit and confirm, rollback on health, `nft`, `iptables` and `netsh` backends, audit chain; bypass detection in the sensor (BK-N100..N105) | BK-N100..N105, BK-N110..N125 | M | Tests NT-27..NT-41 green, NT-40 on a real `iptables`; a pilot block applied, confirmed and rolled back from the panel stand-in |
| M15 | Telemetry and audit (`go/telemetry`, `go/audit`, `possessio-telemetry`): one event schema, allowlist and pseudonyms, non-blocking bus, hash-chained trail with Ed25519 checkpoints, RFC 5424 export over TLS, TCP or UDP in JSON, CEF or LEEF, panel API for destinations, ingestors for Coraza, Tetragon, collector and the gate log | BK-T10..T77 | M | Tests TT-01..TT-22 green; one pilot SIEM receives decisions, WAF matches and Tetragon alerts over TLS for two weeks; with the SIEM down the gate's latency is unchanged and the drops are reported; `verify-audit` finds an edited line |
| M14 | Passkey re-onboarding (optional, does not block 1.0): posture in the bundle with two signatures to leave, wizard option and "I am under attack", WebAuthn RP in the gate (S-0018 variant 1A), onboarding with uniform answers, e-mail code through the chosen relay, account directory adapter, session binding, correlation policy, signals S1..S8, unsupported-browser page, review queue | BK-O10..O94 | L | Tests OT-01..OT-34 written first and green; a pilot app goes `normal` → `paranoia` → `normal` with two signatures; stuffing against the login reaches the app zero times in `paranoia`; a copied app cookie is refused; one passkey cannot log in to a second account under the default policy |

Research items R1 to R6 of [guard.md §16](guard.md#16-research-items-not-in-any-milestone) (WASM, per-request resource attribution, host enforcement, response DLP, object capabilities, tuning of the readiness thresholds) are not in any milestone; anything that needs files, traces or kernel hooks on the backend host stays there.

## Cross-cutting work in every milestone

- Threats: each milestone closes the `ST-nn` threats its requirements cover, with a test per threat; the offensive battery from the lab is ported and run against the suite stack.
- Supply chain: SBOM, pinned dependencies with hashes, blocking SCA, reviewed AI-generated code. From M1 on, every image is minimal, rootless, signed with SBOM and SLSA provenance, and deployed by digest (BK-H10..H23); runtime detection rules ship in M2 (BK-H31).
- Protected base on the edge and gate machine (S-0053): Tetragon provisional now; Shirudo as the full base once it runs on distribution kernels and leaves pre-release.
- Docs: English and pt-BR in the same commit; the compatibility matrix updated for every tested gateway, IdP and CA version.
- No remote and no publication until the maintainer decides.

## Risks to the plan

| Risk | Effect | Response |
|---|---|---|
| step-ca cannot omit the IDP from its CRL (**verified** 2026-11-28: it always adds one) | M2 needs `possessio-crl` | `possessio-crl` built in `go/pki` (`BuildCRL`, S-0015 §14) |
| Keycloak DPoP or client-policy APIs change between releases | M3 slips | Pin to tested versions; contract per release |
| Backends that cannot add a verifier are the majority | Many plain-header exceptions | Verifier libraries for more stacks move earlier; exceptions expire |
| DBSC draft changes again | M6 rework | M6 last before release; draft version pinned |
| Latency of profile B does not fit a gateway | Embedded profile needed | Discovery measures it (BK-L29); profile C stays available |
