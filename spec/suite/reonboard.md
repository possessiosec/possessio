# Passkey re-onboarding for legacy apps without MFA, and the `paranoia` posture

**English** · [Português (Brasil)](reonboard.pt-BR.md)

> Draft 0.2.0 · 2026-11-29 · implemented in Go in `go/reonboard` and wired into the gate (§12). Decision: [S-0018](adr/S-0018-reonboard.md) (**proposed**). Builds on [web-and-passkey.md](web-and-passkey.md) (`BK-W10+`, `BK-D10+`), [guard.md](guard.md), [sensor.md](sensor.md), [control-plane-sync.md](control-plane-sync.md) and [../passkey-and-dbsc.md](../passkey-and-dbsc.md). Rules `BK-O10..O94`, tests `OT-01..OT-34`, threats ST-118..ST-135 and ST-260..ST-262.

## 1. Why

A legacy web application under credential stuffing or account takeover often has no MFA and cannot be changed to get one. The maintainer asked for a way to put a strong factor in front of it from the outside: when the deployment is in a `paranoia` posture, every block goes up, the browser must support DBSC, every account goes through a new onboarding with a passkey, the administrator picks the mail relay that sends the confirmation, and only **after** the passkey login does the person log in to the legacy application. Possessio then watches which passkey corresponds to which successful legacy login and forces the passkey again when the relation looks wrong (one passkey trying several accounts, for example).

In short this is an authenticating proxy with phishing-resistant MFA in front of an application that has none. The idea is defensible; the review below fixes the four places where the first version was fragile.

## 2. Adversarial review of the concept

| Idea as proposed | Problem | Adjustment in this spec |
|---|---|---|
| Re-onboard every account with a passkey when under attack | The attacker who already has the password, and often the mailbox, enrolls a passkey before the victim and "launders" the account | Early enrollment offered in `normal` posture (§5.1); the first enrollment needs a valid legacy login **and** a code typed from e-mail; the e-mail address comes only from the legacy directory; notice to the addresses on file; review queue for high-value accounts; an attack epoch that re-verifies passkeys enrolled during the attack (BK-O14, BK-O20..O27) |
| Confirm by a link sent by e-mail | Teaches users to click links in e-mail exactly while phishing is active | A code typed in the same flow, no authenticating link in any message; relay chosen by the administrator, with SPF, DKIM and DMARC checked (BK-O30..O35) |
| DBSC required | Today **probable** support is mainly Chrome and Edge on desktop; others are locked out | Maintainer's decision: in `paranoia` DBSC is **mandatory** and an unsupported browser gets a clear "unsupported browser" page before any credential is typed. In `normal`, DBSC when available; without it, short sessions and step-up (BK-O70..O74) |
| A second login in the legacy app after the passkey | Friction, and the legacy cookie stays stealable | The second login stays (the app keeps its own session), but the gate binds the app's cookie to the passkey session and its DBSC key and refuses the cookie anywhere else (BK-O40..O46) |
| Learn passkey ↔ login N-N by default | N-N by default lets one stolen passkey reach many accounts | Default 1 passkey → 1 account and 1 account → up to 5 passkeys; N-N per account group in the panel, loosening with two signatures (BK-O50..O55) |

## 3. Postures

The posture is set per protected application in the signed bundle (BK-R11). It is not a route mode: route modes (`off`, `monitor`, `enforce`, S-0003) stay, and `paranoia` only ever tightens them.

| | `normal` (default) | `paranoia` |
|---|---|---|
| Route modes | As configured, with expiry (S-0003) | Every protected route `enforce`; `monitor` and `off` ignored while active, except the declared public paths (BK-O16) |
| Passkey | Offered after legacy login (early enrollment), never required by the posture | Required before the legacy login form is forwarded at all |
| DBSC | When the browser supports it | Mandatory; unsupported browsers get the unsupported-browser page |
| Legacy session without a passkey session | Accepted unless already bound (anti-downgrade BK-X3) | Refused |
| Guard | Contracts and patches follow their own modes | Contracts and restrict-only patches in `monitor` go to `enforce`; learned tightenings with readiness are promoted |
| Coraza/CRS (BK-G15) | Its own mode | `enforce`, at the CRS paranoia level set for the posture (default PL2) |
| Correlation policy | Its own mode (default `enforce`) | `enforce` |
| Deception (S-0013) | Unchanged | Unchanged (it has its own legal sign-off) |
| Fence (S-0017) | Unchanged | Unchanged; a bypass detected opens a proposal, never an automatic block |

## 4. Architecture

```mermaid
flowchart LR
    b["Browser"] --> px["Proxy (Envoy)<br/>Coraza/CRS"]
    app["Native app<br/>(Possessio SDK)"] --> px
    px --> g["possessio-gate<br/>posture · passkey RP · DBSC<br/>correlation · guard"]
    g --> w["Legacy web app"]
    g -- "read" --> reg[("Registry<br/>credentials · edges")]
    en["possessio-enroll<br/>(single writer)"] --> reg
    g -- "enroll / link" --> en
    en -- "lookup (read only)" --> dir[("Account directory<br/>of the legacy app")]
    en -- "code · notice" --> relay["Mail relay<br/>chosen by the admin"]
    cp["Control plane<br/>(panel or open stand-in)"] -- "signed bundle" --> g
    s["possessio-sensor"] -. "signals" .-> cp
    cp -. "review queue · posture" .- op["Operators"]
```

- The **gate** hosts the WebAuthn relying party for the application (`/.possessio/passkey/*`) and the onboarding pages (`/.possessio/onboard/*`), terminates DBSC as in S-0009, binds sessions and enforces the correlation policy. Where the RP lives is variant 1 of S-0018: in the gate with a dedicated WebAuthn library (1A, accepted 2026-11-29); Keycloak (1B) was not chosen.
- **`possessio-enroll`** stays the single writer (S-0006): it stores passkey credentials and correlation edges, sends codes and notices, and is the only component that reads the account directory.
- The **account directory** is a read-only adapter the customer provides: a database view, LDAP or an API of the legacy app, returning per login identifier the e-mail on file, when it last changed (if known), a previous address (if known), whether the account is disabled, and whether it is high value.
- The **panel** (commercial console, S-0008) only signs posture changes, picks the relay, edits policies and works the review queue. Every decision is in the open gate. The open repository ships the stand-in commands `possessio reonboard posture|relay|policy|review` in the CLI (specification only).

## 5. Flows

### 5.1 Early enrollment (`normal`)

After a successful legacy login, the gate shows an interstitial offering a passkey (skippable, at most once per 7 days per account). Accepting runs the same steps as §5.2 from the e-mail code on, because the legacy login just happened in this browser. The goal is that `paranoia` finds most active accounts already enrolled before an attack.

### 5.2 First enrollment in `paranoia`

```mermaid
sequenceDiagram
    participant B as Browser
    participant G as possessio-gate
    participant W as Legacy web app
    participant E as possessio-enroll
    participant D as Account directory
    participant R as Mail relay
    B->>G: GET /.possessio/onboard
    G-->>B: page + DBSC registration (pre-auth session)
    B->>G: DBSC register (new browser key)
    Note over B,G: no DBSC registration in the window → unsupported-browser page, no credential typed (BK-O72)
    B->>G: POST legacy credentials (onboarding route)
    G->>W: forward as the app's login
    W-->>G: 302 + Set-Cookie (success) or failure
    G->>G: strip Set-Cookie, end the app session
    G-->>B: same answer in every case ("if the data is right, we sent a code")
    G->>E: success: start enrollment(acct, onboarding id, DBSC jkt)
    E->>D: lookup(login) → e-mail on file, changed_at, high value
    E->>R: 8-digit code to the e-mail on file
    B->>G: POST code
    G->>E: verify(code, onboarding id, DBSC jkt)
    B->>G: WebAuthn registration (UV required)
    G->>E: store credential + edge(credential, acct)
    E->>R: notice to the address(es) on file
    Note over E: high value or e-mail changed recently → held for review (BK-O23, BK-O24)
    G-->>B: passkey ready, log in
```

### 5.3 Daily login in `paranoia`

```mermaid
sequenceDiagram
    participant B as Browser
    participant G as possessio-gate
    participant W as Legacy web app
    B->>G: GET /login
    G-->>B: passkey page (DBSC-bound pre-auth session)
    B->>G: WebAuthn assertion (UV)
    G-->>B: passkey session __Host-pk (bound to the DBSC key)
    B->>G: POST /login (legacy credentials) + __Host-pk + DBSC cookie
    G->>G: acct = pseudonym(login field); policy(credential, acct)?
    alt outside the policy
        G-->>B: refused; credential suspended; signal S1
    else allowed
        G->>W: forward
        W-->>G: 302 + Set-Cookie app_session
        G->>G: link hash(app_session) ↔ passkey session ↔ credential ↔ acct
        G-->>B: 302 + app_session
    end
    B->>G: GET /account (app_session + __Host-pk + DBSC cookie)
    G->>W: forward + Possessio-Context
```

### 5.4 Re-challenge

On a suspicion signal (§6.6) the gate ends the passkey session of the account concerned and asks for a fresh assertion with user verification: a redirect to `/.possessio/passkey/verify` for pages, `401` with `error="insufficient_user_authentication"` (RFC 9470) for API calls. A repeated signal also asks for an e-mail code.

## 6. Rules

### 6.1 Posture (`BK-O1x`)

| ID | Rule |
|---|---|
| BK-O10 | The posture is `normal` (default) or `paranoia`, per protected application, set only in the signed bundle (BK-R11). No client, header or request field can select or signal it. |
| BK-O11 | `paranoia` only tightens. Entering it is a tightening (one signature, BK-R14); leaving it is a loosening and needs the local second signature (two-party rule, BK-R14). |
| BK-O11a | **Maintainer's decision (2026-12-07, replaces the one of 2026-11-30):** loosening always needs the local second signature, also while the applied state and the bundle are in `paranoia`. One administrator alone still tightens anything during an attack, but loosens nothing. The local floor's `underAttackLoosening` accepts only `two`; `one` makes the floor invalid. Every change applied in `paranoia` goes to the SIEM as an alarm (`cpsync.applied` with `under_attack`). Closes the risk recorded as ST-382 (two bundles signed by the control key alone: enter `paranoia`, then loosen). |
| BK-O12 | Activation is by an operator only (S-0018 variant 2A, accepted): as a choice in the installation wizard (`possessio init`, written to the first bundle) or with the panel's **"I am under attack"** action, which signs a bundle entering `paranoia`. Guard, Coraza, sensor and deception signals open a proposal in the panel with the evidence and may highlight that action; they never switch the posture. |
| BK-O13 | While `paranoia` is active the gate applies the table of §3: every protected route in `enforce`; guard contracts and restrict-only patches in `monitor` in `enforce`; learned tightenings with readiness promoted; Coraza in `enforce` at the posture's CRS level. The guard's automatic demotion on a refusal spike still applies to learned tightenings and raises an alarm. |
| BK-O14 | Activation fixes an **attack epoch**: `epoch_start` = activation time minus a lookback (default 14 days). A passkey registered before `epoch_start`, with no open signal, stays active. One registered after it is re-verified with an e-mail code at its next use. Every legacy session not bound to a passkey session stops being accepted at activation. |
| BK-O15 | `paranoia` has an owner and a review date (≤ 30 days). It never expires by itself, because expiry would loosen; review dates raise alarms until someone renews or leaves the posture with two signatures. |
| BK-O16 | Public paths (static assets, health, the onboarding and passkey endpoints, declared public pages) are listed in the configuration. Everything else is protected; an unlisted path is protected. |
| BK-O17 | Before activation the panel (or `doctor`) shows readiness: share of accounts active in the last 30 days that already have a passkey, share of sessions on browsers that completed DBSC, relay check result (BK-O33). It informs, it does not block. |

### 6.2 Enrollment (`BK-O2x`)

| ID | Rule |
|---|---|
| BK-O20 | Early enrollment in `normal`: offered after a successful legacy login in the same browser; requires that legacy session and an e-mail code (BK-O30). The same strength as in `paranoia`, so that a passkey enrolled during an unnoticed attack is no easier. |
| BK-O21 | First enrollment in `paranoia`: DBSC-bound onboarding session → legacy credentials on the onboarding route → the gate forwards them as the app's login, detects success (BK-O43), strips every `Set-Cookie` and ends the app session (app logout endpoint when configured) → e-mail code → WebAuthn registration with user verification and a discoverable credential → notice → active, or held (BK-O23, BK-O24). |
| BK-O22 | The e-mail address comes only from the account directory. The user never types or chooses the destination of a code. An account without an address on file goes to the review queue. |
| BK-O23 | If the directory shows that the address changed after `epoch_start` (or within the lookback in `normal`), the enrollment is held for review, and the notice also goes to the previous address when the directory knows it. |
| BK-O24 | High-value accounts (directory flag, panel list or rule) are held for review on their first enrollment in `paranoia`. The reviewer verifies out of band by a procedure the deployment documents; the decision is audited with the reviewer's identity. One signature by default, two as a local option. |
| BK-O25 | Limits: at most 2 new passkeys per account per 24 h; per source address, per ASN and per DBSC key limits on onboarding starts; guard budgets (BK-F) on the onboarding route. Exceeding a limit is a signal (S2). |
| BK-O26 | The onboarding route answers the same way, with the same status and a fixed minimum delay, whether the account exists, the password is right, the directory has an address or the code was sent. It is never an oracle of valid credentials. |
| BK-O27 | Adding a passkey to an account that has an active one needs an assertion with an existing passkey (BK-W20), or, when the user lost it, legacy login + e-mail code + notice + quarantine (BK-W14) during which the new passkey cannot add or remove others. |
| BK-O28 | Stored per credential: credential id, public key, sign counter, `BE`/`BS` flags, AAGUID, creation time, status. Written only by `possessio-enroll` (S-0006). The gate reads with a cache ≤ 60 s (BK-E22). |
| BK-O29 | RP ID and allowed origins are configuration (the app's registrable domain by default). Attestation `none` is accepted; `BE`, `BS` and AAGUID are risk signals (BK-W21). A passkey proves the user, never the device (BK-W3). |

### 6.3 E-mail code and relay (`BK-O3x`)

| ID | Rule |
|---|---|
| BK-O30 | Code: 8 decimal digits from a CSPRNG, single use, valid 10 minutes, at most 5 wrong attempts per onboarding (then it ends), bound to the onboarding id and to the DBSC key thumbprint of that session; stored only as a hash. |
| BK-O31 | No message carries a link that authenticates, confirms or registers anything. A code message has the code, the application's name, time and coarse place (country), and asks the person to type it only on the official address, written as text. A notice carries a report code for the help desk. |
| BK-O32 | The administrator picks the relay in the panel among the relays configured: SMTP submission with TLS required (port 587 with STARTTLS, or 465) and authentication, or a provider's HTTP API through an adapter. TLS is verified; there is no plaintext fallback. Relay credentials live in KMS or Vault (S-0011). |
| BK-O33 | `doctor` checks the `From` domain: SPF, DKIM signature by the relay, DMARC aligned with `p=quarantine` or `p=reject`. Activating `paranoia` with a failing check needs an explicit acknowledgment recorded with its owner. |
| BK-O34 | If the relay fails, delivery is retried with backoff; after the last attempt the person sees the uniform message and an alarm counts failures. With the relay down no new enrollment completes (fail closed); existing passkeys keep working. |
| BK-O35 | At most 3 codes per destination per hour and 10 per day, so the feature cannot be used to flood a mailbox. Messages exist in the four documentation languages and follow the language of the onboarding page. |

### 6.4 Session binding (`BK-O4x`)

| ID | Rule |
|---|---|
| BK-O40 | After a passkey assertion the gate sets the passkey session cookie `__Host-pk` (opaque id, `Secure`, `HttpOnly`, `SameSite=Lax` or stricter), bound to the DBSC key of the browser (mandatory in `paranoia`). Defaults: 30 minutes idle, 12 hours absolute. |
| BK-O41 | In `paranoia` the legacy login route is forwarded only inside a valid passkey session; otherwise the gate answers with the passkey page (pages) or `401 insufficient_user_authentication` (API). Legacy credentials never reach the app outside a passkey session, except on the onboarding route (BK-O21). |
| BK-O42 | Before forwarding a legacy login the gate extracts the login identifier from the declared field, canonicalizes it with the app's declared rules (case, whitespace, Unicode form), computes the account pseudonym and evaluates the correlation policy (BK-O51). A request with the field repeated, in two encodings or ambiguous is refused (BK-G2x). A violation is refused before forwarding. |
| BK-O43 | Legacy login success is the app setting its session cookie on a login route (BK-D11) and, when configured, a success predicate (status, `Location` pattern). On success the gate links `hash(app cookie) ↔ passkey session ↔ credential id ↔ account pseudonym` (extends BK-D12). |
| BK-O44 | Once linked, the app cookie authorizes a protected path only together with the linked passkey session and a valid DBSC short cookie. Any mismatch is refused, the app session is ended (logout endpoint when configured) and signal S3 is raised. |
| BK-O45 | App logout, passkey session end, credential suspension and DBSC revocation end the linked sessions on both sides. |
| BK-O46 | In `normal`, a legacy session that was bound to a passkey session is never accepted again without it (anti-downgrade, BK-X3). |

### 6.5 Correlation (`BK-O5x`)

| ID | Rule |
|---|---|
| BK-O50 | The registry keeps edges `(credential hash, account pseudonym)` with first seen, last seen, count and status. Edges record what happened; they never grant anything the policy does not allow. |
| BK-O51 | Cardinality policy, global and per account group, set in the panel: `one_to_many` (**default**: a passkey reaches 1 account; an account has at most 5 passkeys), `one_to_one`, or `many_to_many` (a passkey reaches at most *k* accounts, default 3, only inside a declared shared group). Any loosening (larger caps, `many_to_many`, larger groups) needs the local second signature (BK-R14). |
| BK-O52 | The edge of a passkey to its account is created at enrollment. Under `many_to_many`, the first legacy login to another account of the group, inside a passkey session, creates a pending edge that becomes active only after the e-mail code of **that** account. |
| BK-O53 | In `normal` the policy runs in its own mode (default `enforce`; `monitor` with owner and expiry, S-0003). In `paranoia` it is `enforce`. Violations are counted per route and per signal. |
| BK-O54 | Learning is what the edges show: which passkeys reach which accounts, and how often. Learned patterns may propose a tighter policy (proposals only, as BK-G6x); they never loosen one. |
| BK-O55 | Deleting a credential deletes its edges; disabling an account in the directory suspends its edges at the next lookup. |

### 6.6 Suspicion signals and re-challenge (`BK-O6x`)

| ID | Rule |
|---|---|
| BK-O60 | Signals and default actions: |

| Signal | Detected when | Action |
|---|---|---|
| S1 | A passkey session tries a legacy login to an account outside the policy | Refuse before forwarding; suspend that credential until it is re-verified with the e-mail code of its own account; notice to that account |
| S2 | An account gets more new passkeys than the limit, or onboarding limits are exceeded (BK-O25) | Hold the new passkeys for review; re-challenge the account |
| S3 | An app cookie arrives without its linked passkey session or DBSC cookie | Refuse; end the app session; re-challenge the account |
| S4 | More than 3 failed legacy logins inside one passkey session | End the passkey session; re-challenge |
| S5 | High-confidence signal tied to the session: guard contract violation, Coraza anomaly score above the threshold, diversion by deception, sensor-reported bypass from the session's source | Re-challenge the account; the signal's own module acts as specified there |
| S6 | DBSC refresh fails or a different key is presented | End the passkey session and the app session |
| S7 | `BE`/`BS` flags or AAGUID change for the same credential | Re-challenge with e-mail code |
| S8 | A legacy login succeeds for an account without a passkey session while `paranoia` is active | Critical alarm (the gate was bypassed); proposal to the fence (S-0017) |

| ID | Rule |
|---|---|
| BK-O61 | A re-challenge is a fresh WebAuthn assertion with user verification, bound to the session's DBSC key; a second signal for the same account within 24 hours also asks for an e-mail code. |
| BK-O62 | Signals never delete a credential and never lock the account owner out: S1 suspends only the credential that misbehaved, and the account's own passkeys keep working after re-verification. Per-account signal actions are rate-limited so that an attacker cannot keep a victim in a loop of challenges. |
| BK-O63 | Signals go to the SIEM with pseudonyms only (BK-R16). |

### 6.7 DBSC (`BK-O7x`)

| ID | Rule |
|---|---|
| BK-O70 | In `paranoia`, the passkey session and every protected path require DBSC (route policy `dbsc`, or `dpop+device` for native-app routes). There is no fallback to cookies alone. |
| BK-O71 | A browser that does not complete DBSC registration within the window (BK-D40, by behavior, never by `User-Agent`) gets the **unsupported browser** page: what happened (the service is under protection), which browsers work (from the pinned compatibility matrix), what to do (another browser, or the native app), in the page's language. API calls get `403 {"error":"unsupported_browser"}`. The page has no way around it. |
| BK-O72 | The DBSC check happens on the first page of the passkey or onboarding flow, before any credential is typed, so nobody types a password into a browser that will be refused. (Registration before login depends on the pinned DBSC draft; **not verified**.) |
| BK-O73 | In `normal`, DBSC when the browser supports it; without it, the passkey session lasts 15 minutes idle and 8 hours absolute, and sensitive operations need step-up (BK-W12, BK-W30). |
| BK-O74 | Native apps with the Possessio SDK prove the device with DPoP and the registry; they do not need DBSC and the posture never refuses a registered device for lack of it. The passkey goes through the system browser (BK-W10). |

### 6.8 Personal data (`BK-O8x`)

The correlation is personal data under the LGPD: it links a person's credential to their account and to their behavior. These rules are the technical part; the legal basis and the impact report belong to the controller (the customer) and are **to be confirmed with its DPO**, not legal advice.

| ID | Rule |
|---|---|
| BK-O80 | Purpose: protecting accounts and preventing fraud on the protected application. The expected basis is legitimate interest (LGPD art. 7, IX) with the security duty of art. 46; the deployment template includes the legitimate interest assessment and the impact report (RIPD). No biometric data is processed: user verification happens on the person's device and never reaches Possessio. |
| BK-O81 | Minimization: account pseudonym = HMAC-SHA-256 of the canonical login identifier with a per-deployment key in KMS; credential ids hashed; no password and no e-mail address stored by the gate or the registry (the address is read from the directory at send time); delivery logs keep a hash of the destination and its domain; source addresses truncated (/24, /48) in edges and signals. |
| BK-O82 | Retention: edges deleted 90 days after `last_seen`, or with their credential; signals 90 days; delivery logs 30 days. Configurable down, never up without a recorded reason. |
| BK-O83 | Rights of the data subject: the panel exports and deletes everything linked to an account (via the directory lookup); deleting edges means the person enrolls again. |
| BK-O84 | Data stays in the deployment's region; upstream telemetry is aggregated and opt-in (BK-R16). |
| BK-O85 | The onboarding page says what is stored and why and links to the controller's privacy notice (configured URL). |

### 6.9 Operations and failure (`BK-O9x`)

| ID | Rule |
|---|---|
| BK-O90 | The panel signs posture changes, picks the relay, edits cardinality policies and high-value rules, and works the review queue; it holds no decision logic (S-0008). The open CLI stand-in covers the same operations. |
| BK-O91 | Fail closed: directory, relay or registry write side down → no enrollment completes; registry read side unreachable beyond its cache → `paranoia` routes refuse (BK-X5). |
| BK-O92 | Help-desk recovery: after out-of-band verification an operator issues a single-use recovery code (valid 30 minutes) for one account; it needs two operators in `paranoia`, sends a notice to every address on file and puts the new passkey in quarantine (BK-W14). |
| BK-O93 | Metrics per application and route: onboarding funnel (started, code sent, code verified, passkey created, held), unsupported-browser count, re-challenges per signal, reviews pending and their age, relay delivery rate. |
| BK-O94 | Every posture change, review decision, recovery code and policy change is in the hash-chained audit with its signers. |

## 7. Integration with the other components

| Component | What it gives | What it receives |
|---|---|---|
| Gate (`BK-E`, `BK-X`) | RP endpoints, onboarding, session binding, correlation, DBSC | Posture and policies in the bundle |
| Guard (`BK-G`, `BK-F`) | Contract on the onboarding and login routes (field canonicalization, ambiguity refusal), budgets for BK-O25, S5 signals | `paranoia` promotions (BK-O13) |
| Coraza/CRS (BK-G15) | Anomaly score as S5 | `enforce` at the posture's CRS level |
| Sensor (`BK-N`) | Bypass (S5, S8), host indicators as proposals | Nothing: the sensor stays read-only |
| Fence (S-0017) | Closes a bypass after S8, by operator decision | A proposal |
| Deception (S-0013) | Diversion as S5 | Unchanged by the posture |
| `possessio-enroll` | Single writer of credentials and edges, directory lookup, mail | Enrollment requests from the gate |
| Keycloak (optional) | RP under S-0018 variant 1B | — |
| Panel / CLI stand-in | Posture, relay, policies, review | Metrics, proposals |

## 8. Contract tests (`OT-*`)

Cases in `spec/contract/reonboard-cases.json`, generated by `tools/contract/generate-reonboard.ts` (independent of the implementations), and run against every gate implementation (ST-113). Each case is a declarative script: the runner plays the browser (cookies, DBSC key), the authenticator (the case's P-256 key), the legacy app, the directory and the relay. 33 cases; OT-18 depends on the transport and is a unit test of each implementation (`go/reonboard/relay_test.go`).

| Test | Case | Expected | Rules |
|---|---|---|---|
| OT-01 | Bundle without posture | `normal` | BK-O10 |
| OT-02 | Request header or field claiming a posture | Ignored | BK-O10 |
| OT-03 | Bundle leaving `paranoia` with one signature | Refused | BK-O11 |
| OT-04 | Bundle entering `paranoia` with one signature | Applied | BK-O11 |
| OT-05 | `paranoia` active, route configured `monitor` | Behaves as `enforce` | BK-O13 |
| OT-06 | `paranoia` review date passed | Still `paranoia`, alarm raised | BK-O15 |
| OT-07 | Unlisted path in `paranoia` | Protected | BK-O16 |
| OT-08 | Passkey registered after `epoch_start` used in `paranoia` | E-mail re-verification asked | BK-O14 |
| OT-09 | Legacy session not bound, at activation | Refused afterwards | BK-O14 |
| OT-10 | Onboarding with wrong password, unknown account, no address, valid data | Same status, same body, delay ≥ the floor | BK-O26 |
| OT-11 | Onboarding success | No app `Set-Cookie` reaches the browser; app session ended | BK-O21 |
| OT-12 | Code destination supplied by the client | Ignored; address only from the directory | BK-O22 |
| OT-13 | Address changed after `epoch_start` | Enrollment held; notice to the previous address | BK-O23 |
| OT-14 | High-value account, first enrollment in `paranoia` | Held for review | BK-O24 |
| OT-15 | Third new passkey for one account within 24 h | Held; signal S2 | BK-O25 |
| OT-16 | Code reused, expired, 6th wrong attempt, bound to another DBSC key | Refused; onboarding ends on the 6th | BK-O30 |
| OT-17 | Rendered code and notice messages | No URL that carries a token or code | BK-O31 |
| OT-18 | Relay without TLS or with an invalid certificate | Not used; alarm | BK-O32 |
| OT-19 | Fourth code to one address within an hour | Not sent; uniform answer | BK-O35 |
| OT-20 | Legacy login POST in `paranoia` without passkey session | Not forwarded; passkey page or `401 insufficient_user_authentication` | BK-O41 |
| OT-21 | Login field repeated, or in two Unicode forms | Refused before forwarding | BK-O42 |
| OT-22 | Passkey of account A logs in to account B under `one_to_many` | Refused before forwarding; credential suspended; S1 | BK-O51, BK-O60 |
| OT-23 | Same under `many_to_many` inside the group | Pending edge until B's e-mail code | BK-O52 |
| OT-24 | Policy loosened with one signature | Refused | BK-O51 |
| OT-25 | Linked app cookie sent from another browser (other DBSC key, no `__Host-pk`) | Refused; app session ended; S3 | BK-O44 |
| OT-26 | App logout | Passkey session and DBSC session ended | BK-O45 |
| OT-27 | Bound legacy session in `normal` without passkey session | Refused | BK-O46 |
| OT-28 | Four failed legacy logins in one passkey session | Session ended; re-challenge | BK-O60 (S4) |
| OT-29 | S1 against an account | Only the offending credential suspended; the owner's passkey works after re-verification | BK-O62 |
| OT-30 | Browser without DBSC in `paranoia` | Unsupported-browser page before any credential form; API `403 unsupported_browser` | BK-O71, BK-O72 |
| OT-31 | `User-Agent` of a supported browser without DBSC registration | Still unsupported | BK-O71 |
| OT-32 | Registered native device (DPoP) in `paranoia` without DBSC | Allowed | BK-O74 |
| OT-33 | Edges, signals and logs | No login identifier, e-mail, password or full address in clear | BK-O81, BK-O63 |
| OT-34 | Directory or relay down during onboarding | Enrollment does not complete; existing passkeys work | BK-O34, BK-O91 |

A Lean statement belongs with the mode rule in `formal/`: whatever the bundle says, the decision under `paranoia` is never more permissive than under `normal` for the same request (monotonicity). To be written with the next update of the proofs.

## 9. Threats

ST-118 to ST-135 in [threat-model.md](threat-model.md#passkey-re-onboarding-and-paranoia-posture). The two Critical ones are inherent to any re-onboarding by e-mail: the attacker who already holds the password and the mailbox enrolls first (ST-118), and a real-time phishing proxy that relays password and code to enroll the attacker's passkey (ST-120). The epoch, notices, review queue, quarantine and correlation reduce them; they do not remove them, which is why early enrollment in `normal` is the most important measure.

## 10. Alternatives considered

| Alternative | When it fits | Why not the default |
|---|---|---|
| Early enrollment only, no `paranoia` | No attack yet | It is part of this design (§5.1); alone it leaves stragglers unprotected during an attack |
| Passkey only on risk signals, no global posture | Attack limited to a few accounts or routes | Possible with the same rules (re-challenge, S1..S8); it misses accounts the signals do not see |
| Keycloak in front, OIDC with passkey, identity injected into the app | Customer already runs or wants an IdP; app can accept an identity header or assertion | Larger project; the app still needs a trusted way to receive the identity (S-0002); S-0018 variant 1B |
| No passkey: login limits, leaked-password check, CAPTCHA, device reputation | Immediate relief within hours | Does not stop an attacker with the right password; useful as a complement, and the guard budgets already cover limits |
| Mandatory TOTP or e-mail OTP on every login | Browsers without DBSC must keep working | Phishable in real time; used here only to bootstrap the passkey |

## 11. Open questions

1. Whether the pinned DBSC draft allows registration on a pre-authentication response (BK-O72).
2. Which DBSC browsers are supported at the time of activation; the unsupported-browser page reads the compatibility matrix, which needs a test per browser version.
3. Whether the lookback of 14 days for `epoch_start` should be set from the first attack signal seen instead of a fixed value.
4. How much of the account directory the typical legacy app can expose (address change date and previous address are often missing, which weakens BK-O23).

## 12. Implementation (Go)

Package `go/reonboard` (2026-11-29), standard library and `jsonstrict` only; no new dependency. The 33 contract cases pass, as do the unit tests of the verifier, the relay and the operations.

| Part | Where | Notes |
|---|---|---|
| WebAuthn relying party | `go/reonboard/webauthn` | The project's own verifier, chosen by the maintainer over an external library (2026-11-29). Attestation ignored (registered format required, `none` with empty `attStmt`), ES256, EdDSA and RS256 ≥ 2048, UV and UP required, exact origins, `crossOrigin` and `topOrigin` refused, `rawId` equal to the authenticator data. CBOR decoder: definite lengths, shortest form, no 8-byte arguments, no duplicate keys. Compared with go-webauthn v0.18.2 outside the repository: 17,696 mutated ceremonies, none accepted here and refused there (ST-260) |
| Posture | `posture.go` | Entering: one signature; leaving or lowering the CRS level: a `local` signature plus another distinct one (same `Signer` as the control-plane sync). Owner and review date ≤ 30 days; never expires; alarm when overdue; attack epoch |
| Login identifier | `login.go` | Form or JSON; repeated field, field also in the query, combining marks, zero-width and format characters, and non-ASCII letters whose case maps into ASCII are refused. HMAC pseudonym |
| Code and limits | `codes.go` | 8 digits, HMAC only, bound to the onboarding and the DBSC key, 10 min, the 6th attempt ends it; 3/h and 10/day per address |
| Flows | `engine.go`, `flows.go` | `/.possessio/onboard/*` and `/.possessio/passkey/*`; in `paranoia` the first page only starts DBSC registration and has no form, the next step without DBSC is the unsupported-browser page (API 403). Uniform answer with a minimum delay and an alarm when a response passes it (ST-262). App `Set-Cookie` stripped and app session ended on the onboarding route. Holds for changed address, high value, cap and limit (S2); second passkey in quarantine. Re-verification by typing the login (the pseudonym must match) and an e-mail code. Pending edge under `many_to_many` |
| Relay | `relay.go` | SMTP 587 with STARTTLS or 465, verified certificate and AUTH required, no plaintext fallback; retry with exponential backoff |
| Store | `store.go` | `Store` interface (writer is `possessio-enroll`, S-0006); `MemoryStore` for tests and single-node use |

### 12.1 Wiring into the gate

The wiring keeps plain `ext_authz` (Envoy gRPC or `http_service` with `with_request_body`). The gate is in the data path only where the engine needs the application's answer: on its own routes, the login `POST` and the logout the gate itself calls the legacy application over HTTP and answers in place of the backend; on protected and public routes the engine only decides and Envoy forwards. No `ext_proc` is needed.

| Part | Where | What |
|---|---|---|
| Route kind | `go/gate/config.go` | `"require": "reonboard"`, accepted only with the module registered (`config.MODULE_MISSING`), and the gate refuses to start without `Options.Browser` |
| Decision order | `go/gate/browser.go`, `gate.go` | Without DPoP, `DPoP` scheme or a token with `cnf` the request is the browser: the application's `Authorization` is left alone. With any of them it is a native device and proves DPoP, token and registry as in `dpop+device`; a failure is refused and never falls back to the browser (BK-X3). Then extensions (guard, deceive) on a provisional pass, the anti-bot challenge, and only then the engine, which has side effects (codes, calls to the application). Engine error: `503 unavailable.REONBOARD`. A forward keeps the gate's `possessio-context`; the flow cannot write identity headers. Answers have the decision kind `respond` (decision log and sync telemetry) |
| Host | `go/reonboard/gatehost` | `gate.BrowserFlow`: builds `reonboard.Request` (normalized path, query, headers, body only when seen, source, route mode, `Device` from the core, `HostForwards`); turns `Deferred` into a pass with the `Cookie` header without the Possessio cookies, and every other response into `respond` with each `Set-Cookie` apart. A body declared but not seen on a route the engine answers is `503 unavailable.REONBOARD_BODY` |
| Browser DBSC | `gatehost`, `go/dbsc` | `RegisterDBSC` creates the anchor cookie `__Host-possessio-dbsc` and sends `Secure-Session-Registration` to `/.possessio/dbsc/register`; refresh at `/.possessio/dbsc/refresh`; short cookie `__Host-possessio-dbsc-bound`. A valid short cookie gives the engine the key thumbprint; a live session with an expired short cookie gets `401` with `Secure-Session-Challenge`, never a pass on the anchor alone (BK-D3). `EndDBSC` revokes the session and clears both cookies (BK-O45). Both cookie names start with `__Host-possessio-`, which the engine strips before the application |
| Legacy application | `gatehost.HTTPUpstream` | `http(s)://host[:port]` only; no redirects, timeout, 1 MiB answer limit; client `possessio-*`, `x-possessio-*`, XFCC and hop-by-hop headers never go; the gate's assertion for this request goes along |
| Engine | `go/reonboard` | `Request.HostForwards` and `Response.Deferred`; `Answers(method, path)`; `StripOwnCookies` exported; `ReportSession(sig, header, source)` signals the account of the `__Host-pk` session |
| Adapters | `go/adapter` | `Decision.ResponseCookies` and `Verdict.ResponseCookies`; Envoy gRPC appends each `Set-Cookie` (`APPEND_IF_EXISTS_OR_ADD`) on answers and passes and keeps the gate's content type; `http_service` does the same and now passes the request body (partial body not seen); `/v1/check` adds `response.cookies` only when present; nginx `auth_request` carries neither the body nor several cookies and answers `503 unavailable.REONBOARD_ADAPTER` |
| Posture | `gatehost.PostureChange` | The control-plane bundle has no `posture` member yet, so the posture comes from local configuration (`{"posture","owner","reviewBy","lookbackDays","crsLevel"}`, strict JSON), signed as `local` (`local-config`) and applied with `Engine.SetPosture`: entering `paranoia` works, leaving it while running still needs the second signature. The `possessio-l7` runtime layer used by the challenge is not read here: it carries no owner, review date or signature |

Mapping of the anti-bot challenge (S-0032, S-0033) to the signals of §6:

| Challenge outcome on a request with a `__Host-pk` session | Signal |
|---|---|
| `challenge.INVALID` (forged proof) or `challenge.REPLAY` (proof used again) | S5 for the session's account: re-challenge, with the BK-O62 cap |
| `challenge.REQUIRED`, `EXPIRED`, `WEAK`, `MULTIPLE`, `PROVIDER_UNAVAILABLE` | None: normal under attack or for a slow client |
| Risk score above the threshold (S-0033) | None: the score never refuses on its own, and ending a session is a refusal |

Tests: `go/gate/browser_test.go` (route kind, order, native device, no fallback, extension and challenge before the flow, identity headers), `go/reonboard/host_test.go`, and `go/reonboard/gatehost/gatehost_test.go`, which runs requests through `envoy.Request`, `core.Adapter`, `gate.Check`, the host and the real engine, with the legacy application on an HTTP test server: onboarding page with the DBSC offer, DBSC registration and refresh feeding the engine, `paranoia` without DBSC (API `403 unsupported_browser`, page `303` to the passkey), forward without the Possessio cookies, legacy login answered by the gate with both application cookies, login without the body refused, logout ending DBSC, native device in `paranoia`, local posture, the S5 mapping. The adapter tests cover the cookies and content type in Envoy gRPC, `http_service`, `/v1/check` and nginx.

Not done yet, in order:

1. A shared store for passkey sessions, cookie links, onboarding state and the browser DBSC sessions (Redis, as the replay cache), and the PostgreSQL read side for credentials and edges. Until then, one gate replica or sticky sessions by `__Host-pk` (ST-261).
2. The `posture` member in the bundle schema of the control-plane sync (S-0024), which does not exist yet, with `SetPosture` fed from the verified bundle and the two signatures carried over; `possessio init` writing it in the wizard; the CLI stand-in `possessio reonboard posture|relay|policy|review`.
3. `cmd/possessio-gate` building the engine and the host from configuration (application, relay, keys from the KMS); it waits for item 5, since there is no directory adapter to give it.
4. `doctor`: SPF, DKIM and DMARC of the `From` domain (BK-O33) and readiness (BK-O17).
5. Directory adapters (database view, LDAP, HTTP) and HTTP API relay adapters.
6. Serving the passkey script (`/.possessio/passkey.js`, from `web/`) from the gate: today the path is not one the engine answers, so it goes to the application in `normal` and is sent back to the passkey in `paranoia`.
7. The Lean statement of monotonicity (`paranoia` never more permissive than `normal`), with the next update of the proofs.
