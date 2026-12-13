# Activation, license and usage metering

**English** · [Português (Brasil)](licensing.pt-BR.md)

> 0.1.0 · implemented in `go/license` and wired into `possessio-gate`. Decision: [S-0049](adr/S-0049-agpl-and-activation.md). Code licenses: [LICENSING.md](../../LICENSING.md).

## 1. Why

The code is open (AGPL-3.0-only on the server side, Apache-2.0 in the client SDKs). What is paid is a service: the intelligence feed and rules, signed updates, the managed console and the SLA. The gate needs to know whether that service is active and how much of it is used, without ever letting a billing problem become a security problem or an outage.

Three rules shape everything below:

1. **The license never touches a decision.** An expired, missing, invalid or exceeded license changes nothing in what the gate allows or refuses. It only produces warnings and ends the right to the paid service.
2. **The check is offline.** The gate verifies the license token against a root embedded in the binary. No call home is needed to start, to keep running or to protect.
3. **Usage comes from the gate itself.** Active devices and protected applications are counted from the gate's own decision log, inside the customer's network, and only aggregated numbers leave it.

## 2. Terms

- **Activation**: the one-time registration that gives a gate its first token. The free tier is also a registered, signed token.
- **License token**: compact JWS ES256 signed by the Possessio issuing root, with `typ` `possessio-license+jwt`.
- **Active device**: a device key the gate verified in at least one request that passed without a failure during a calendar month (UTC). The key is the DPoP thumbprint (`jkt`), else the `x5t#S256` of a checked client certificate, else the registered device id. A phone app and a browser with a bound key count the same way.
- **Protected application**: an origin (`https://host[:port]`) of a gate route that served at least one counted request in the month. Several routes of the same origin are one application; iOS, Android and web clients of the same API are one application.

## 3. Requirements (`BK-LC`)

### License and protection

| ID | Rule |
|---|---|
| BK-LC01 | No license state changes a gate decision. The license code receives decisions already taken (as a `DecisionLog`) and has no reference to the gate; the gate package does not import it. Unregistered, invalid, not yet valid, expired and over-limit gates protect exactly like a valid one. |
| BK-LC02 | The token is verified offline against the issuing roots embedded in the binary (`go/license/roots.json`, JWK EC P-256, `kid` = RFC 7638 thumbprint). The source tree ships the list empty; the release build adds the production public key after the root ceremony. Without a root every token is refused and the gate runs unregistered. |
| BK-LC03 | Compact JWS, at most 8 KiB, header exactly `{"alg":"ES256","kid","typ":"possessio-license+jwt"}`, raw 64-byte signature. Anything else is `license.MALFORMED`; an unknown `kid` is `license.UNKNOWN_ROOT`; a bad signature is `license.BAD_SIGNATURE`. |
| BK-LC04 | The payload is RFC 8785 canonical JSON with exactly `v` (1), `lic` and `sub` (ids `^[a-z0-9][a-z0-9-]{0,63}$`), `tier` (`free` or `paid`), `iat` ≤ `nbf` < `exp` (seconds), `lim` `{"apps","devices"}` (integers ≥ 1) and `feat`. A missing, extra or out-of-range member is `license.SCHEMA`. Refusal reasons never carry the token. |
| BK-LC05 | `feat` lists paid services from `feed`, `updates`, `console`, `sla`, without repetition. A `free` token lists none. |

### States and warnings

| ID | Rule |
|---|---|
| BK-LC10 | States: `unregistered` (no token), `invalid` (token refused), `not_yet_valid`, `valid`, `expired` (`now` ≥ `exp`), `over_limit` (devices or applications above the token's limits). Only `valid` with `tier` `paid` is entitled to the paid service. |
| BK-LC11 | Every state other than `valid`, and `expiring` (14 days or less before `exp`), is a warning: a line in the process log and an event in the decision log for the SIEM (`license.unregistered`, `license.invalid`, `license.not_yet_valid`, `license.expired`, `license.over_limit`, `license.expiring`), with `protection: unchanged`. The warning is repeated once a day while it lasts. |
| BK-LC12 | A new token replaces the current one only if it verifies, has the same `sub` and an `iat` not older than the current one (`license.CUSTOMER_MISMATCH`, `license.ROLLBACK`). A refused replacement keeps the current token. |
| BK-LC13 | The token and the month's usage are stored in `POSSESSIO_LICENSE_DIR` (directory 0700, files 0600, atomic write with directory fsync) and reloaded on restart. A token file that fails to verify becomes a warning, never a startup failure. |

### Metering

| ID | Rule |
|---|---|
| BK-LC20 | A decision counts only when it is `allow`, or `monitor-allow` without a failure reason, and carries a verified device key (§2). Refusals, challenges, monitor passes with a failure and requests without a key do not count. |
| BK-LC21 | Devices are counted with a HyperLogLog of 2^16 one-byte registers (64 KiB): linear counting up to 350,000 devices, raw estimate above, standard error about 0.41%. The test suite holds the error under 2% from 1 to 1,000,000 devices. |
| BK-LC22 | Replicas of the gate merge by taking the maximum of each register; the merge of two replicas equals the count of the union. |
| BK-LC23 | A device limit is exceeded only above `limit × 1.02`, so the estimate's error never makes a customer within the limit look over it. |
| BK-LC24 | Each device key enters the counter as SHA-256 of `possessio-meter/v1`, the license id, the month and the key; only register values are kept. The stored state and the report hold no key, thumbprint, certificate, user or IP. The salt per license and month stops linking a device across months or customers. |
| BK-LC25 | Applications leave the gate only as `AppID` = SHA-256 of `possessio-app/v1`, the license id and the origin. The origin itself stays in the local state. |
| BK-LC26 | A month closes when a counted decision of the next month arrives or when the clock passes into it; a late record of a closed month is ignored. A change of license id closes the current month, so no device is counted under two salts in the same period. |

### Renewal, reports and the paid service

| ID | Rule |
|---|---|
| BK-LC30 | Manual activation: `POSSESSIO_LICENSE_FILE` points to the token delivered by the registration. |
| BK-LC31 | Renewal: with the control plane sync on, `POSSESSIO_LICENSE_URL` is fetched every hour with the gate's sync mTLS certificate. The answer is a token and goes through BK-LC03..LC05 and BK-LC12 like any other. The current token travels to the sync endpoint in the `possessio-license` header, so the Possessio service decides what it delivers; the bundle verification of the sync does not change. |
| BK-LC32 | Usage report: with the sync on, `POSSESSIO_USAGE_URL` receives, every hour, a canonical JSON per month: `v`, `lic`, `month`, `final`, `gate` (organization of the sync certificate), `at`, `status`, `devices`, `apps`, `appIds`, `hll` `{"p","registers"}`. A closed month (`final: true`) that fails to send is retried in the next cycle. Without the sync, renewal and report URLs are a configuration error; metering still runs and is visible locally. |
| BK-LC33 | The service side enforces entitlement: the Possessio feed, update and console endpoints refuse or narrow content for a token that is not entitled. The gate-side check is advisory; under AGPL anyone can remove it, and nothing in the protection depends on it. |
| BK-LC34 | A lapsed license must never make the gate's policy stale. The hosted control plane keeps publishing the customer's last policy (routes, CRL, device CA, JWKS) with a valid `nextUpdate`, without new feed content, and offers the policy for export so the customer can run its own control plane. Otherwise BK-R13 would turn a billing lapse into `enforce` routes failing closed. |

## 4. Acceptance criteria

1. A token signed by an unknown key, with an altered payload, `alg` other than ES256, a non-canonical payload, an extra member or a `free` token with services is refused with the right reason (BK-LC02..LC05).
2. For each state the warning, the entitlement and the absence of any effect on the decision match §3 (BK-LC01, BK-LC10, BK-LC11).
3. An older token or one for another customer does not replace the current one (BK-LC12).
4. The estimate stays within 2% from 1 to 1,000,000 devices; merging replicas equals counting the union (BK-LC21, BK-LC22).
5. Only verified passes count; the stored state and the report contain no device key and no origin in clear (BK-LC20, BK-LC24, BK-LC25).
6. A restart keeps the token and the month's count; a closed month that failed to send is sent later (BK-LC13, BK-LC32).

Tests: `go/license/license_test.go`, `go/cmd/possessio-gate/license_test.go`.

## 5. Report format

```json
{"apps":2,"appIds":["…"],"at":"2027-01-02T00:00:00Z","devices":2,"final":true,"gate":"acme",
 "hll":{"p":16,"registers":"…"},"lic":"lic-1","month":"2026-12","status":"valid","v":1}
```

Members are sorted (RFC 8785). `registers` is base64url without padding of the 65,536 registers, so the service merges replicas itself.

## 6. Gate configuration

| Variable | Meaning |
|---|---|
| `POSSESSIO_LICENSE_DIR` | Absolute, clean path of the state directory. Without it nothing is stored and the count restarts with the process. |
| `POSSESSIO_LICENSE_FILE` | Activation token delivered by the registration. |
| `POSSESSIO_LICENSE_URL` | Renewal endpoint (needs `POSSESSIO_SYNC_CONFIG`). |
| `POSSESSIO_USAGE_URL` | Usage report endpoint (needs `POSSESSIO_SYNC_CONFIG`). |

## 7. Threats

ST-550 to ST-569 are reserved for this front.

| ID | STRIDE | Threat | Mitigation | Rules | Residual |
|---|---|---|---|---|---|
| ST-550 | D | A billing lapse turns into an outage: the license check or the end of the paid feed blocks requests | The license code cannot reach a decision (no reference to the gate, enforced by test); the hosted control plane keeps signing the last policy after a lapse | BK-LC01, BK-LC34 | Low |
| ST-551 | S, E | Someone forges a token to get the paid service or higher limits | ES256 against an embedded root; closed header and payload; canonical payload; the service side checks entitlement again | BK-LC02..LC05, BK-LC33 | Low |
| ST-552 | T | A rebuilt gate with its own root or with the check removed claims entitlement | Allowed by the AGPL for the local check; the paid service is enforced by the Possessio endpoints with the token and the mTLS identity, not by the gate | BK-LC33 | Accepted |
| ST-553 | T | An old token (longer limits, still valid dates) is replayed to replace a newer, narrower one | Replacement only with the same customer and a newer or equal `iat` | BK-LC12 | Low |
| ST-554 | I | Metering leaks who uses the bank's app (device keys, users, IPs) to Possessio | Only HyperLogLog registers of salted hashes and opaque application ids leave the gate; nothing identifying in the state or the report | BK-LC24, BK-LC25 | Low |
| ST-555 | I | The registers are used to test whether a known device key was active (membership probe) | Salt by license and month; the vendor sees registers, not hashes; a positive probe would need the device key, which never leaves the device | BK-LC24 | Low |
| ST-556 | T, R | The customer undercounts by running replicas that do not report, or by deleting the state | Accepted: the report is the customer's statement; contractual audit right and comparison with the decision log volume in the SIEM | BK-LC32 | Accepted |
| ST-557 | D | An attacker with many fresh DPoP keys inflates the device count and the customer's bill | Only requests that passed the gate count (BK-LC20): a fresh key without a valid bound token and registration does not pass on `dpop+device` routes; plain `dpop` routes count keys with a valid token | BK-LC20 | Medium |
| ST-558 | D | A malformed or huge renewal answer or state file crashes the gate | Size limits (8 KiB token, 256 KiB state), strict parser, refusal becomes a warning | BK-LC03, BK-LC13 | Low |
| ST-559 | T | Estimate error pushes a customer just under the limit into `over_limit` warnings and lost entitlement | 2% tolerance above the limit, five times the standard error | BK-LC21, BK-LC23 | Low |
| ST-560 | R | A month that fails to send is lost and the vendor bills on a partial count | Closed months queue until sent; the partial report is marked `final: false` | BK-LC32 | Low |

## 8. Not covered yet

- Browsers bound only by a DBSC session (without DPoP or a client certificate) are not counted; this undercounts in the customer's favor until the DBSC module exposes its session key to the decision log.
- A device that uses an mTLS-only route and a DPoP route is counted twice (two keys).
- The production issuing root does not exist yet: generating it in a KMS, publishing its public key and embedding it in the release build are pending.
- The Possessio side (registration, issuing, feed and report endpoints, BK-LC33, BK-LC34) is outside this repository.
