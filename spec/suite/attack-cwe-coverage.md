# Possessio coverage in MITRE ATT&CK and CWE

**English** · [Português (Brasil)](attack-cwe-coverage.pt-BR.md)

> Draft 0.1.0. Catalogs: **ATT&CK v20.1** (Enterprise and Mobile; see the [version history](https://attack.mitre.org/resources/versions/)) and **CWE 5.0** ([announcement](https://cwe.mitre.org/news/)), marked against the [2025 CWE Top 25](https://cwe.mitre.org/top25/). Possessio sources: the [threat model](threat-model.md) and the threat tables of each module (495 `ST-*` threats), the [threat traceability](threat-traceability.md), the formal model in `formal/` (319 Lean theorems), the offensive battery (`go/battery`, `go/sensor/battery`, 210 `BAT-*` cases) and the laboratory battery of legacy applications (six vulnerable applications attacked without and with Possessio in front). Where the two languages differ, English prevails.

## 1. How to read

ATT&CK describes what the attacker does; CWE describes the weakness exploited. Possessio does not fix the application. It sits in front of it (and, optionally, on its host) and changes what each technique can achieve. Each row says **how** a technique is covered, **by which layer**, **to what degree** and **with what evidence**.

**Layers**

| Layer | What it does | Where |
|---|---|---|
| Possession gate | Requires proof of key possession: DPoP (RFC 9449), device certificate over mTLS (RFC 8705), passkey, DBSC, Service Worker request signatures and device attestation. A copied token or cookie without the key is useless. | `go/gate`, SDKs, `go/passkey`, `go/dbsc`, `go/bsig`, `go/attest` |
| Edge | WAF (Coraza with OWASP CRS), layer 7 limits, anti-bot challenge, edge exploit hardening, deadline-bound virtual patches | `go/waf`, `go/l7`, `go/challenge`, `deploy/envoy` |
| Guard | Positive route and field contract learned from legitimate traffic; virtual patches that only restrict | `go/guard` |
| Deception | Diverts sources already caught attacking to an isolated fake zone without real data | `go/deceive` |
| Host | Read-only sensor on the legacy host, fence (firewall that closes the gate bypass), egress containment and self-healing web root, learned AppArmor profile | `go/sensor`, `possessio-fence`, `possessio-tracer` |
| Telemetry | Hash-chained audit trail, redacted SIEM export, per-device history | `go/telemetry`, `go/audit`, `go/history` |
| Shirudo | Mandatory protected base on the edge and gate machine (S-0053, BK-PB01..BK-PB08): the installer and `start.sh` refuse a host without one. Full base: Shirudo with the suite’s upatches refuses exec and outbound connections of `envoy`, `possessio-gate` and `possessio-waf` with `EPERM` (ST-620, ST-621). Provisional base on hosts where Shirudo does not run: Tetragon, monitor first, then enforce, which kills the process instead of refusing the call. Not run against a real Shirudo in this version, nor built and signed with its toolchain (BK-PB02, BK-PB04 partial). On the legacy web server the base is optional: two upatches confine the web server and its descendants (BK-PB09 partial, ST-627, ST-628) and the sensor reports readiness and the release to move to (BK-PB10, BK-PB11); the learned profile of `possessio-tracer shirudo` becomes kernel containment of the worker (exec, web root writes, sockets, outbound) and an ingress lock that only lets the edge reach the application, observation first and block only after the window ([shirudo-legacy.md](shirudo-legacy.md), BK-SL01..BK-SL41, ST-746..ST-757) | `deploy/container/install.sh`, `deploy/hardening/shirudo/`, `deploy/hardening/tetragon/` |

**Degree**: **Prevents** (the technique does not reach its effect on the protected route or component); **Neutralizes use** (the artifact can still be stolen but not used); **Contains** (it may work, but damage is bounded); **Detects** (it works and leaves a reliable signal); **Partial** (the "Limit" column says what is left out); **Not covered** (out of scope by design).

**Evidence**: **Lean** (a theorem about the rule in the formal model, a property of the model, not of the code byte for byte); **Battery** (an offensive battery case attacks the threat); **Test** (tests cite the threat or its mitigating rules); **Lab** (measured by the legacy battery); **Design only** (specified, not implemented on main). A test that cites a threat shows someone wrote it with the threat in mind, not that it is sufficient.

## 2. Legacy battery numbers (Lab)

| Measure | Without Possessio | With Possessio |
|---|---|---|
| Manual attacks with evidence in the response | 28 of 34 succeeded | **3 of 34** succeeded |
| sqlmap | injected and read data in 3 applications | refused in all 6 |
| nuclei high or critical findings | 3 | 0 |
| ffuf paths found (DVWA) | 8 | 0 |
| Application crashes during the run | 8 | 0 |

The three that succeeded are the most concrete gaps here: **OS command injection** (DVWA), **IDOR** on another user's basket (Juice Shop) and the **exposed `/ftp` directory** (Juice Shop). The concurrent legitimate user worked 100 % of the time on DVWA, WebGoat and bWAPP; Mutillidae (14 %), Struts2 (67 %) and Juice Shop (84 %) saw legitimate traffic refused.

## 3. ATT&CK Enterprise

v19 split the old Defense Evasion into **Stealth** (TA0005) and **Defense Impairment** (TA0112); rows use the new IDs (for example T1685, T1689).

### 3.1 Possession gate

| Tactic | Technique | How | Degree | Evidence | Threats |
|---|---|---|---|---|---|
| Lateral Movement | T1550.001 Application Access Token | Key-bound token (`cnf.jkt`, `cnf.x5t#S256`); each call carries a DPoP proof signed by the device key or its mTLS certificate; `Bearer` use of a bound token refused in every mode | Prevents | Lean (`jkt_identifies_key`, `foreign_key_proof_denied`, `enforce_allows_only_proven`), Battery (BAT-GATE, BAT-ADP), shared vectors, conformance catalog | T1, T2, T6, ST-02, ST-116, ST-349 |
| Lateral Movement | T1550.004 Web Session Cookie | The application cookie alone never authorizes a protected route in `enforce`; DBSC binds the session to the browser key; Service Worker signatures (RFC 9421) bind the cookie to the first key that used it | Prevents (Partial: window between login and binding; browsers without DBSC) | Lean (`app_cookie_alone_never_authorizes`, `bound_cookie_never_rebinds`), Battery (BAT-POS-08..11) | ST-16, ST-126, ST-490..ST-496 |
| Credential Access | T1528 Steal Application Access Token | Theft still possible; the stolen token is useless without the hardware key | Neutralizes use | As T1550.001 | T1, T18 |
| Credential Access | T1539 Steal Web Session Cookie | As T1550.004 | Neutralizes use (Partial) | As T1550.004 | ST-16, ST-490, ST-492 |
| Credential Access | T1557 Adversary-in-the-Middle | Proof bound to method and URL (`htm`, `htu`) and token (`ath`); device mTLS; origin-bound passkey | Prevents | Lean (`context_bound_to_request`), Test | T3, T4, T5, ST-120 |
| Credential Access | T1111 MFA Interception | In the `paranoia` posture, a phishing-resistant passkey in front of the legacy login; a real-time phishing proxy cannot enroll its passkey for the victim | Prevents (Partial: outside `paranoia`) | Lean, Test | ST-118, ST-120 |
| Credential Access | T1606.001 Web Cookies | The assertion to the backend is a short JWS (≤ 30 s) signed with a KMS or HSM key; the adapter strips client identity headers | Prevents | Lean (`identity_stripped_before_backend`, `context_lifetime_at_most_30s`), Battery (BAT-ADP-02, BAT-ADP-08) | ST-02..ST-04, ST-181 |
| Credential Access | T1649 Steal or Forge Authentication Certificates | Separate device and infrastructure CAs, non-exportable CA keys, monotonic CRL number, attestation before issuance | Prevents | Lean (`regression_refused`), Battery (BAT-PKI-05, BAT-ENR) | ST-36, ST-37, ST-190, ST-193 |
| Persistence | T1098.005 Device Registration | Single writer for the device registry; attestation before issuance; passkey registration needs a device-bound session plus step-up | Prevents | Lean (`step_up_of_other_operation_never_registers`), Battery (BAT-ENR-17, BAT-POS-05..07) | ST-14, ST-25, ST-190 |
| Defense Impairment | T1689 Downgrade Attack | DPoP to `Bearer` refused; the client cannot choose the mode and `monitor` expires; weak algorithms refused | Prevents | Lean (`anti_downgrade_every_mode`, `client_cannot_choose_mode`, `relaxed_mode_expires`, `weak_signature_rejected`) | T2, T7, ST-10, ST-11, ST-223 |
| Defense Impairment | T1685 Disable or Modify Tools (against the gate) | Gate down or failing fails closed; the adapter never turns an error into allow | Prevents | Lean (`gate_unavailable_fails_closed`, `adapter_forwards_only_allow`), Battery (BAT-ADP) | ST-05, ST-161 |
| Initial Access | T1078 Valid Accounts | A valid password is not enough on a `dpop+device` route: the user's registered device is required; in `paranoia`, the passkey too | Prevents (Partial: token-only routes) | Lean (`device_pass_needs_bound_subject`, `registered_subject_needs_own_device`), Battery | ST-116, ST-118 |
| Credential Access | T1040 Network Sniffing | mTLS on every internal hop; cleartext configuration refused | Prevents | Battery | ST-47, ST-180, ST-184 |

### 3.2 Edge, guard and deception

| Tactic | Technique | How | Degree | Evidence | Threats |
|---|---|---|---|---|---|
| Reconnaissance | T1595.002 Vulnerability Scanning, T1595.003 Wordlist Scanning | WAF scanner rules; guard refuses routes outside the contract; rate limits; sources already caught go to deception | Detects, Contains | Lab (nuclei: 96 % of requests diverted, high findings 3 → 0; ffuf 8 → 0 paths), Battery (BAT-WAF) | ST-136, ST-137 |
| Initial Access | T1190 Exploit Public-Facing Application | CRS on every route; parser ambiguity refused instead of normalized; edge rules for public flaws of backend products; signed, deadline-bound virtual patches that only restrict | Prevents (Partial: command injection passed on DVWA) | Lab (28 → 3 of 34), Lean (`patch_only_restricts`, `unreadable_body_denies`), Battery (BAT-WAF) | ST-64, ST-117, ST-138, ST-720..ST-723, ST-740, ST-741, ST-744 |
| Persistence | T1505.003 Web Shell | WAF blocks the upload; guard blocks execution on an unknown route; the sensor sees the new file; a frozen web root quarantines it and restores the original | Prevents, Detects, Contains | Lab, Test (NT-90..NT-98 in containers), Battery (BAT-SEN) | ST-85, ST-335, ST-336 |
| Execution | T1059.004 Unix Shell | Learned positive AppArmor profile denies `sh`; Tetragon rules detect shells in tier-0 services | Prevents (profile in `enforce`), Detects | Test | ST-42, ST-580..ST-595 |
| Credential Access | T1110.003, T1110.004 Spraying, Stuffing | Buckets per address, certificate and device; proof of work under attack; bot score; reonboard is not a credential oracle and has a minimum delay | Partial | Test | ST-119, ST-262, ST-263, ST-290 |
| Credential Access | T1621 MFA Request Generation | Code sending limited per account and source | Prevents | Test | ST-123 |
| Stealth | T1696 Anti-Automation Evasion | Native challenge and server-signal bot score | Partial: GPU farms, AI solvers and TLS impersonation pass | Test | ST-263, ST-268, ST-274 |
| Impact | T1499.002/.003/.004 Endpoint DoS | Buckets, body and time ceilings, RE2 only, depth limits, `paranoia` only tightens | Prevents (Partial: a botnet below each bucket reaches the backend; slowloris, HTTP/2 and held-worker limits checked in configuration by BAT-DOS-01..04, not under load) | Lab (8 → 0 crashes), Test, Battery | ST-68, ST-290, ST-295, ST-296, ST-299 |
| Impact | T1498 Network DoS | Layers 3 and 4 belong to the network provider | Not covered | — | — |
| Impact | T1565.002 Transmitted Data Manipulation | Browser signature covers `Content-Digest`, method, URL and time; mTLS | Prevents | Test | ST-493, ST-495 |
| Impact | T1491.002 External Defacement | Frozen web root heals | Contains | Test (NT-90..NT-98) | ST-335..ST-338 |
| Collection | T1213, T1119 (IDOR enumeration) | Owner canaries in responses (S-0038, optional, off by default, observes first); output ceilings (S-0034, design only) | Partial / Design only | Lab: Juice Shop basket IDOR **succeeded** | ST-72, ST-300..ST-309, ST-340..ST-348 |
| Lateral Movement | T1210 Exploitation of Remote Services (edge to CA, KMS, Redis, PostgreSQL) | mTLS and default-deny network policy; tier-0 on separate nodes | Contains | Test | ST-47, ST-226 |
| Execution | T1698, T1699 Prompt Injection (against AI-assisted drafting) | AI holds no key and no deploy path; the compiler proves a patch only restricts; human signature | Prevents the effect | Lean (`patches_never_widen_contract`), Battery | ST-66, ST-86, ST-327 |

### 3.3 Host, containment and telemetry

| Tactic | Technique | How | Degree | Evidence | Threats |
|---|---|---|---|---|---|
| Privilege Escalation | T1611 Escape to Host | Rootless read-only containers, dropped capabilities, seccomp (including SCTP and AF_ALG), LSM | Contains | Test (ST-742, 6 tests) | ST-41, ST-183, ST-225, ST-742 |
| Command and Control | T1105, T1071.001 | Legacy host egress closed to the destinations it is shown to use | Contains | Battery (BAT-FEN), Test (NT-90..NT-98) | ST-330..ST-333 |
| Exfiltration | T1041, T1048, T1567 | Same closed egress | Contains (Partial: exfiltration through an allowed destination) | Battery | ST-332 |
| Exfiltration | T1030 Data Transfer Size Limits | Small slow leaks below every ceiling pass, by the spec's own statement | Not covered | — | ST-304 |
| Stealth | T1070 Indicator Removal | Hash-chained local trail; removal, swap and edit detected; SIEM export; per-device evidence freeze | Detects | Lean (`tamper_detected`, `removal_detected`, `swap_detected`), Battery (BAT-TEL) | ST-145, ST-155, ST-403 |
| Defense Impairment | T1685 Disable or Modify Tools | Sensor silence, SIEM destinations removed and forced fallback all raise alarms | Detects | Lean, Battery (BAT-SEN, BAT-TEL) | ST-77, ST-90, ST-148 |
| Defense Impairment | T1685.006 Clear Linux or Mac System Logs | Near real-time tailing; `truncated` event on any shrink | Detects | Battery | ST-87 |
| Defense Impairment | T1685.004 Disable or Modify Linux Audit System Log | auditd or the tracer stopped during learning | Partial, untested | — | ST-237 |
| Defense Impairment | T1685.007 Impair Autonomous Defenses | As prompt injection above | Prevents the effect | Lean, Battery | ST-66, ST-86 |
| Defense Impairment | T1686 Disable or Modify System Firewall | Fence checks the rule each cycle and reapplies it | Detects and repairs | Lean, Battery (BAT-FEN) | ST-97, ST-207 |
| Defense Impairment | T1687 Exploitation for Defense Impairment | Second check behind the first, sandbox of the broken process, patch deadlines and virtual patches for edge CVEs | Contains | Lean (edge certificate), Test | ST-220..ST-229, ST-743 |
| Defense Impairment | T1689 Downgrade Attack (updates and channel) | Lock refuses older versions; rollback only to N-2 without critical CVE; monotonic control plane bundle | Prevents | Lean (`rollback_refused`, `run_monotone`), Battery (BAT-SYNC) | ST-44, ST-48, ST-53, ST-170 |
| Initial Access | T1195.002 (the suite's own supply chain) | Images by digest, signed, provenance verified; signed index with expiry; pinned cosign | Prevents | Battery, Test | ST-40, ST-44, ST-182, ST-200, ST-367 |
| Credential Access | T1552.001, T1552.004 | KMS or HSM keys; references instead of values; explicit acceptance of software keys; log redaction | Partial | Test | ST-46, ST-470..ST-482 |

## 4. ATT&CK Mobile (SDKs)

| Tactic | Technique | How | Degree | Evidence | Threats |
|---|---|---|---|---|---|
| Credential Access | T1635 Steal Application Access Token | Token bound to the hardware key | Neutralizes use | Lean, Battery, vectors in the three SDKs | T1, ST-98 |
| Credential Access | T1634.001 Keychain, T1409 Stored Application Data | Key in Secure Enclave or StrongBox, `ThisDeviceOnly`, excluded from backup; `ReinstallGuard` | Prevents extraction | SDK tests | T18 |
| Credential Access, Collection | T1638 Adversary-in-the-Middle | Device-key mTLS and URL-bound DPoP | Prevents | Lean, Test | T4, T11 |
| Stealth | T1630.003 Disguise Root/Jailbreak Indicators | Attestation (App Attest, Key Attestation) verified server-side before issuance; emulators and software-only keys refused | Partial (at enrollment, not later use) | Test | ST-190, ST-210..ST-216 |
| Stealth | T1655 Masquerading, T1577 Compromise Application Executable | Evidence from another app or a development environment refused | Prevents at enrollment | Test | ST-211, ST-212 |
| Initial Access | T1474.003 (compromised JS or Dart bundle) | The binding signs nothing outside natively fixed origins; no key export | Contains | Test | ST-98, ST-103 |
| Stealth | T1617 Hooking | Instrumentation sees traffic, but the key stays in hardware and tokens are short | Partial | Test | ST-107 |
| Privilege Escalation | T1404 Exploitation for Privilege Escalation | A rooted device driven live by the attacker uses the key in place | Not covered (out of scope) | — | docs/security.md |

## 5. CWE (version 5.0)

`★` marks the 2025 CWE Top 25.

### 5.1 Possession gate

| CWE | Name | How | Degree | Evidence |
|---|---|---|---|---|
| CWE-294 | Authentication Bypass by Capture-replay | `jti` unique per key in the window, `iat`, server nonce; `jti` recorded only after every check | Prevents | Lean (`bad_signature_rejected_early`, `replayed_jti_enforce_never_forwards`, `context_replay_rejected`) |
| CWE-290 | Authentication Bypass by Spoofing | Certificate header accepted only from the mTLS-authenticated edge hop; identities stripped before the check | Prevents | Lean (`cert_header_only_from_edge`), Battery (ST-160) |
| CWE-940 | Improper Verification of Source of a Communication Channel | The gate authenticates its caller; loopback or pod IP is not the edge | Prevents | Battery (ST-162) |
| CWE-288 | Authentication Bypass Using an Alternate Path or Channel | Backend reachable only from the adapter; the sensor detects bypass and the fence closes the port | Prevents (with fence), Detects | Lean (fence), Battery (BAT-FEN) |
| CWE-306 ★ | Missing Authentication for Critical Functionality | Possession-based authentication in front of routes that had none | Prevents | Lean, Battery |
| CWE-304 | Missing Critical Step in Authentication | Token without `sub` on a device route refused | Prevents | Lean (`verified_token_without_sub_denied`), Battery (ST-116) |
| CWE-347 | Improper Verification of Cryptographic Signature | ES256 only; public P-256 `jwk` on the curve; `crit` refused | Prevents | Lean, vectors, conformance |
| CWE-757 | Selection of Less-Secure Algorithm During Negotiation | No `none`, HMAC, short RSA or SHA-1 | Prevents | Lean (`weak_rsa_rejected`, `ed25519_rejected`) |
| CWE-807 | Reliance on Untrusted Inputs in a Security Decision | Mode and release never come from the client | Prevents | Lean (`client_cannot_choose_mode`) |
| CWE-295, CWE-296, CWE-299 | Certificate, chain and revocation validation | Anchor only in the device CA; root embedded in evidence refused; monotonic CRL | Prevents | Lean (`no_device_ca_anchor_rejected`, `regression_refused`), Battery (BAT-PKI) |
| CWE-636 | Not Failing Securely | Gate, WAF and adapter fail closed | Prevents | Lean (`gate_unavailable_fails_closed`, `fail_closed_enforce`), Battery |
| CWE-1188 | Initialization of a Resource with an Insecure Default | Default `enforce`; `monitor` with owner and at most 30 days | Prevents | Lean (`default_is_enforce`, `relaxed_mode_lasts_at_most_30_days`) |
| CWE-178, CWE-41, CWE-180 | Case, path equivalence, validate before canonicalize | One normalizer; invalid escapes refused; the accepted path is the one the backend reads | Prevents | Lean (`accepted_path_same_for_backend`), Battery (ST-115) |
| CWE-522 | Insufficiently Protected Credentials | Credential becomes a non-exportable key plus a short bound token | Prevents | SDK tests |
| CWE-308, CWE-1390 | Single-factor and Weak Authentication | Passkey in front of the legacy login in `paranoia` | Prevents (Partial) | Test |
| CWE-319 | Cleartext Transmission | Redis or PostgreSQL without TLS refused in production | Prevents | Battery (ST-180) |
| CWE-352 ★ | Cross-Site Request Forgery (console) | Origin and token checks in the console | Prevents | Test |

### 5.2 Edge, guard, deception and host

| CWE | Name | How | Degree | Evidence |
|---|---|---|---|---|
| CWE-89 ★ | SQL Injection | CRS; guard | Prevents | Lab (sqlmap refused in all 6) |
| CWE-79 ★ | Cross-site Scripting | CRS | Prevents (Partial: script already in the page uses the key in place, ST-104) | Lab |
| CWE-22 ★ | Path Traversal | CRS; one normalizer | Prevents | Lab (LFI blocked) |
| CWE-434 ★ | Unrestricted Upload of File with Dangerous Type | Upload blocked; execution blocked; web root heals | Prevents, Contains | Lab |
| CWE-917, CWE-94 ★ | Expression Language and Code Injection | CRS; edge rules for public chains (IIS, OGNL) | Prevents | Lab (Struts2 3 → 0), Test (ST-723) |
| CWE-78 ★ | OS Command Injection | CRS; AppArmor profile denies the shell; `php` platform rule 18043 refuses short command chaining in enforce (BK-WAF51) | **Partial**: passed on DVWA before BK-WAF51; DVWA lab rerun pending | Lab, Battery (BAT-WAF-30) |
| CWE-639 ★, CWE-862 ★ | IDOR, Missing Authorization | Outside the gate (the backend authorizes); content canaries proposed | **Partial / Design only**: passed on Juice Shop | Lab |
| CWE-552 | Files or Directories Accessible to External Parties | Route contract in `enforce` refuses unknown routes | **Partial**: Juice Shop `/ftp` passed (it was in the learned traffic) | Lab |
| CWE-444, CWE-436 | Request Smuggling, Interpretation Conflict | Ambiguity refused (CL+TE, duplicate keys, charset, multipart, parameter pollution) | Prevents | Battery (BAT-WAF), Test |
| CWE-235 | Improper Handling of Extra Parameters | Requests beyond the inspected argument count refused | Prevents | Test (ST-740) |
| CWE-125 ★, CWE-787 ★ | Out-of-bounds read and write in backend or edge servers | Edge rules (ranges, Brotli) and patch deadlines | Prevents | Test (ST-720, ST-743) |
| CWE-58 | Path Equivalence: Windows 8.3 Filename | 8.3 short names refused at the edge | Prevents | Test (ST-721) |
| CWE-770 ★, CWE-400 | Unbounded resources | Buckets, body and time ceilings, depth limits | Prevents (Partial) | Lab, Test |
| CWE-1333 | Inefficient Regular Expression Complexity | RE2 only; CEL cost bounded at compile time | Prevents | Lean, Test |
| CWE-307 | Excessive Authentication Attempts | Limits and challenge on login routes | Prevents (Partial) | Test |
| CWE-208 | Observable Timing Discrepancy | Minimum delay in the reonboard credentials step | Prevents | Test (ST-262) |
| CWE-348 | Use of Less Trusted Source | `X-Forwarded-For` only from the authenticated hop | Prevents | Spec, untested (ST-291) |
| CWE-918 ★ | Server-Side Request Forgery | Closed host egress; console `validate` is not a scanner | Contains | Battery, Test |
| CWE-841 | Improper Enforcement of Behavioral Workflow | Learned path signal (signal only; graded responses not built); form tickets design only | Detects (Partial) | Test |
| CWE-117, CWE-93 | Log Injection, CRLF | Line breaks and delimiters escaped before the SIEM | Prevents | Battery (ST-142) |
| CWE-532 | Sensitive Information in Log File | Tokens, proofs, cookies and bodies never leave; WAF values redacted | Prevents | Lean, Battery (ST-139, ST-144) |
| CWE-778, CWE-354 | Insufficient Logging, Integrity Check | Chained trail and blinding alarm | Detects | Lean, Battery |
| CWE-494 | Download of Code Without Integrity Check | Signature, digest and provenance before running | Prevents | Battery, Test |
| CWE-1395 | Dependency on Vulnerable Third-Party Component | Deadlines by severity and virtual patches until the fixed binary lands | Contains | Test |
| CWE-250, CWE-269 | Unnecessary privileges | Rootless containers; unprivileged sensor; what needs root is separate and optional | Contains | Test |
| CWE-1427 | Improper Neutralization of Input Used for LLM Prompting | Findings are untrusted input; AI has no key and no deploy path | Prevents the effect | Lean, Battery |

## 6. Out of scope by design

Already in "What the suite does not protect" of the threat model: a compromised backend or its authorization mistakes (CWE-862, CWE-863, CWE-639; partly detectable, never fixable from outside); a rooted or jailbroken device driven by the attacker (Mobile T1404, T1617, T1516); malware acting inside the bound browser session (T1185); phishing of the authorization request itself with the attacker's `dpop_jkt` (T1566.002; refused on `dpop+device` routes, where that key is not the victim's registered device, but not on token-only routes); network DoS (T1498) and slow leaks below the ceilings (T1030).

## 7. Gaps and what else to cover, by cost and impact

The traceability counted 172 threats without an automated test (47 of them rated) when this map was written; after items 1 to 5 below it counts 157. The ones that matter most for ATT&CK and CWE, in priority order:

| # | Gap | ATT&CK / CWE | Cost | Impact | Next step |
|---|---|---|---|---|---|
| 1 | Command injection passed on DVWA | T1190, T1059.004 / CWE-78 | Low | High | **Done:** `php` platform rule 18043 (BK-WAF51) refuses `;id`, `&&id`, `|w`, `$(id)`; BAT-WAF-30. Lab rerun of DVWA pending |
| 2 | Missing gate tests: passkey as persistence (ST-14), reused step-up (ST-15), cookie stolen before binding (ST-16, Lean only) | T1098.005, T1550.004 / CWE-294, CWE-837 | Low | High (core of the gate) | **Done:** BAT-POS-01..11; BK-W20 now binds the step-up to the registration operation; BK-D22 first DBSC binding wins; 7 Lean theorems |
| 3 | ATT&CK technique and CWE fields in SIEM events | all | Low | High for the SOC | **Done:** `attack` and `cwe` attributes from a fixed table (BK-T15) |
| 4 | Console OIDC login untested (forged token, mix-up, replay) | T1606, T1550.001 / CWE-347, CWE-346 | Low to medium | High | **Done:** ST-420..427 all cited by tests; new cases for hostile discovery and code or token leaks |
| 5 | Layer 7 DoS untested: botnet below each bucket, slowloris, HTTP/2 rapid reset, held workers, WAF breaker | T1499.002, T1499.003 / CWE-400, CWE-770 | Medium | High | **Done in configuration:** BAT-DOS-01..04 check the reference edge with negative mutations; load measurement in `deploy/lab/l7` still the 2026 run |
| 6 | IDOR and bulk collection | T1213, T1119 / CWE-639, CWE-862 | Medium | High (two Top 25 entries) | Turn on S-0038 (canaries) where there are accounts, build the volume half (S-0034), measure again on the Juice Shop basket |
| 7 | Exposed files and directories learned as normal | CWE-552, CWE-548 | Low | Medium | Open: needs route learning in the product with a person's approval (lab gap L16); the lab learner auto-approves what legitimate users browse |
| 8 | Host profile learning untested (poisoned window, rare path, auditd downgrade) | T1685.004 / CWE-1188 | Medium | Medium | Tie ST-230..ST-246 to the S-0051 tests or mark them superseded |
| 9 | Graded path responses, attack cost and page insertion are design only; the endless maze is on a branch | T1595, T1190 / CWE-841 | Medium | Medium | Let the CI queue land the maze; build form tickets first (they stop ready-made exploits) |
| 10 | Protected base only checked against a stub and a plain BPF LSM | T1068, T1611, T1059.004 / CWE-269 | Medium | High | Run `install.sh check` against a real Shirudo and build and sign the upatches with its toolchain (BK-PB02, BK-PB04, BK-PB09) |
| 11 | Live use on a rooted device | Mobile T1404, T1617 | High | Medium | Per-operation step-up with passkey and fresh attestation on high-value operations; future work |
