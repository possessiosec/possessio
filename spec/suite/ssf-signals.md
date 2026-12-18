# Identity provider signals, problem details and VEX (`BK-RV`, `BK-PD`, `BK-SC`)

**English** · [Português (Brasil)](ssf-signals.pt-BR.md)

Decision: amendment to [S-0063](adr/S-0063-fapi-profile.md). Code: `go/ssfrecv/`, `go/gate/gate.go` (`revocation`),
`go/gate/redis_ssf.go`, `go/gate/problem.go`, `go/cmd/possessio-gate/ssf.go`, `tools/release/vex.ts`. Tests:
`go/ssfrecv/ssf_test.go`, `go/gate/revocation_test.go`, `go/gate/redis_ssf_test.go`, `go/gate/problem_test.go`,
`go/cmd/possessio-gate/ssf_test.go`, `tools/release/vex.test.ts`, and clause `FAPI2SP-5.3.4-3-revocation` checked by
`go/conformance/fapi_test.go`.

## 1. Why

A sender-constrained access token is useless to a thief without the key, but a token taken together with the device,
or one whose account the bank has just disabled, stays good until it expires. FAPI 2.0 §5.3.4 asks the resource server
to check revocation, and S-0063 left that as a deviation. The OpenID Shared Signals Framework lets the identity
provider push the fact ("session revoked", "account disabled") to the gate as it happens, with no call per request and
no change to the legacy application.

Versions checked on 2026-12-10: OpenID Shared Signals Framework 1.0, OpenID CAEP 1.0 and OpenID RISC 1.0, all Final
(September 2025); RFC 8417 (SET), RFC 8935 (push), RFC 8936 (poll), RFC 9493 (subject identifiers), RFC 9457
(problem details), OpenVEX 0.2.0.

## 2. Signals (`BK-RV`)

| ID | Rule |
| --- | --- |
| BK-RV01 | `POSSESSIO_SSF_CONFIG` names a JSON file: `issuer`, `audience`, one of `jwksUri` (https) or `jwks`, `delivery` (`urn:ietf:rfc:8935` or `urn:ietf:rfc:8936`), optional `algs`, `subjectIssuer`, `retainSeconds` (900 to 30 days, default 1 day), `maxAgeSeconds`, and for poll `pollEndpoint` (https) and `pollTokenFile`. A SET is accepted only with `typ` `secevent+jwt`, a signature from the transmitter's JWKS with an allowed algorithm, `iss` equal to `issuer`, `audience` in `aud`, no `sub` and no `exp` (SSF §4.1), `iat` inside `maxAgeSeconds` and not ahead of the clock, a `jti`, and `sub_id`. Refusals use the RFC 8935 codes: `invalid_request`, `invalid_key`, `invalid_issuer`, `invalid_audience`, `authentication_failed`. |
| BK-RV02 | Push: `POST /v1/ssf/push` on the gate's internal listener, `Content-Type: application/secevent+jwt`, up to 64 KiB. 202 with no body when accepted, 400 with `{"err","description"}` and `Content-Language` when refused, 503 with `Retry-After` when the store is down (the transmitter retries). The signed SET authenticates the transmitter. |
| BK-RV03 | Poll: the gate posts `{"maxEvents":100,"returnImmediately":true,"ack":[...],"setErrs":{...}}` with the bearer read from `pollTokenFile` on every request. Accepted SETs are acknowledged, refused ones go back in `setErrs`, and a SET that failed on the store is neither, so it comes again. |
| BK-RV04 | Subjects (RFC 9493, SSF §3): `iss_sub`; `opaque` (the token `sub`, with `subjectIssuer` as issuer, default the token issuer); `complex` with `user` and an opaque `session` (matched to the token's `sid`). Other formats (email, phone, device only) are accepted and recorded as not matched. |
| BK-RV05 | Events. A cut (every token of the subject issued at or before the event falls): CAEP `session-revoked` without a session, `token-claims-change`, `credential-change` with `change_type` `revoke` or `delete`, `assurance-level-change` with `change_direction` `decrease`, `device-compliance-change` to `not-compliant`; RISC `credential-compromise`, `account-credential-change-required` and the deprecated `sessions-revoked`. A session mark: CAEP `session-revoked` with a session. A block until re-enabled, plus a cut: RISC `account-disabled`, `account-purged`. Unblock: RISC `account-enabled`. Everything else (risk level, session established, identifier changes, SSF verification and stream updates, unknown types) is accepted and recorded only. |
| BK-RV06 | A SET seen before (same `jti`, within `maxAgeSeconds`) is answered as accepted and not applied again. A refused SET does not burn its `jti`. The `jti` is recorded only after every mark of the SET is stored: a SET that fails on the store halfway is not acknowledged, and when the transmitter sends it again it is applied, not taken as a repeat. |
| BK-RV07 | Every write keeps the newest: the cut keeps the larger instant, and the account state keeps the event with the later instant. An event delivered late never undoes a newer one. |
| BK-RV08 | The store keys are a hash of issuer and subject (or session); the `sub` is never stored or logged in clear. |
| BK-RV09 | The event instant is `event_timestamp` (seconds), or the SET `iat`, and never later than the receipt: a cut can never kill a token issued after the gate received the signal. |
| BK-RV10 | With the receiver on, every verified access token is checked: a disabled account gives 401 `token.ACCOUNT_DISABLED`, a token with `iat` at or before the cut (or without `iat` when a cut exists) gives 401 `token.REVOKED`, a token whose `sid` is marked gives 401 `token.SESSION_REVOKED`, always with `WWW-Authenticate` `invalid_token`. The client fetches a new token; the identity provider, which sent the signal, decides whether to issue it. |
| BK-RV11 | Store down is 503 `unavailable.REVOCATION`, never "not revoked". |
| BK-RV12 | With the jti cache in Redis the marks go to the same Redis, so a signal delivered to one gate instance holds in all. The Redis ACL user needs `+eval` besides `+get` and `+set`. With the in-memory cache the marks only hold in that instance and the gate warns at start. |
| BK-RV13 | `silenceAlarmSeconds` (0 to 7 days, default off, or twice the verification interval when `verification` is set): no SET accepted for that long opens an `ssf-alarm` audit event (`alarm` `silence`, `state` `open`), which reaches the SIEM like any other event; the next accepted SET closes it (`state` `closed`). The alarm fires on the change, never on every check. |
| BK-RV14 | `verification` `{endpoint (https), streamId, tokenFile, intervalSeconds (300 to 86400, default 3600)}`: every interval the gate asks the transmitter for a verification event with a fresh random `state` (SSF 1.0 §8.1.4.2, bearer from `tokenFile`). A `state` that does not come back before the next request, or a request the transmitter refuses, opens `ssf-alarm` `verification`; the echoed `state` closes it. A quiet stream with no revocations is told apart from a dead one. |

## 3. Problem details (`BK-PD`)

| ID | Rule |
| --- | --- |
| BK-PD01 | `errors.format` in `possessio-gate.json` is `json` (default, the body of always) or `problem`. |
| BK-PD02 | With `problem`, the gate's own refusals (deny and unavailable) go out as `application/problem+json` (RFC 9457) with `type` `about:blank`, `title` the HTTP status text, `status`, and the same `error` member as before, so SDKs and clients that read `error` keep working. The internal reason only appears where it already did (503). No `detail` or `instance` carries request data. Responses of the legacy application are never touched. |

## 4. VEX in the release (`BK-SC`)

| ID | Rule |
| --- | --- |
| BK-SC01 | The release publishes `possessio-gate.openvex.json` (OpenVEX 0.2.0) next to the CycloneDX and SPDX SBOMs, signed keyless like the other artifacts. `govulncheck -format openvex` decides, by call-graph analysis, whether each known vulnerability of a dependency reaches the gate binary; `tools/release/vex.ts` checks the shape (status and justification from OpenVEX, products present) and sets the author and `@id` of the release. |

## 5. Threats

| ID | Threat | Mitigation | Rules | Risk |
| --- | --- | --- | --- | --- |
| ST-890 | A token stolen with the device, or of an account the bank just disabled, stays usable until it expires | Cut, session and block marks checked on every verified token | BK-RV05, BK-RV10 | Low |
| ST-891 | Signals arrive out of order (poll, retries) and a late "disabled" undoes a newer "enabled", or the reverse | Newest wins on every write | BK-RV07 | Low |
| ST-892 | Several gate instances: the signal reaches one and the others keep accepting the token | Marks in the shared Redis; warning when the cache is in memory | BK-RV12 | Low |
| ST-893 | An old SET is replayed to block an account again after it was re-enabled | `jti` remembered for `maxAgeSeconds`, older `iat` refused, newest wins | BK-RV01, BK-RV06, BK-RV07 | Low |
| ST-894 | The revocation store fails and the gate lets revoked tokens through | Store down is 503, not "valid" | BK-RV11 | Low |
| ST-895 | Turning on problem details breaks clients that read `{"error"}` | Opt-in; the `error` member stays with the same value | BK-PD01, BK-PD02 | Low |
| ST-896 | The problem body leaks the internal reason or request data to an attacker | Only `type`, `title`, `status`, `error`; the reason only on 503, as before | BK-PD02 | Low |
| ST-897 | A VEX claims "not affected" for a vulnerability that does reach the gate, or a forged VEX is passed around | Call-graph analysis by govulncheck, shape check, keyless signature with the release identity | BK-SC01 | Low |
| ST-898 | An attacker posts forged SETs to `/v1/ssf/push` to disable accounts (denial of service) | Signature from the configured transmitter only, `iss` and `aud` checked, internal listener | BK-RV01, BK-RV02 | Low |
| ST-899 | The transmitter pauses or drops the stream and the gate stops learning about revocations without anyone noticing | Periodic verification with a fresh state and a silence alarm, both as audit events to the SIEM | BK-RV03, BK-RV13, BK-RV14 | Low |

## 6. Not covered

- Stream management (creating the stream, adding subjects, requesting verification) is done by the operator at the
  transmitter. The gate is a receiver only.
- RFC 7662 introspection: the signals make it unnecessary for revocation; scope sufficiency (§5.3.4 item 4) stays a
  deviation of S-0063.
- A SET whose `iat` is older than `maxAgeSeconds` (default 1 day, at most 7 days) is refused with `invalid_request`.
  If the gate or its store is unreachable for longer than that, revocations still pending at the transmitter are lost
  when they finally arrive: the operator must have the transmitter send them again with a fresh `iat`, or revoke at
  the identity provider by other means (disable the account, rotate the token signing key).
- CSAF advisories, STIX/TAXII and token exchange (RFC 8693) were assessed and left out: they serve the vendor or need
  new services at the identity provider, and do not help protect the legacy application.
