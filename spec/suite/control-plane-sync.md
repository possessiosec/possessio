# Control plane sync

**English** · [Português (Brasil)](control-plane-sync.pt-BR.md)

> 0.2.0 · 2026-11-28 · implemented (§7). Decision: [S-0024](adr/S-0024-control-plane-sync-format.md). Neutral protocol: it serves an organization's own control plane and any managed one alike.

## 1. Why

Gates in many sites need the same policy, CRL, CA chain and registry view. Pushing configuration into each gate needs an open port and lets whoever pushes change security silently. The gate therefore **pulls** a signed bundle, verifies it against a root its own operator pinned, and keeps working on the last valid bundle when the control plane is unreachable.

## 2. Requirements (`BK-R`)

| ID | Rule |
|---|---|
| BK-R10 | The gate pulls; the control plane never connects to the gate. Pull is HTTPS with mTLS, using a per-gate certificate from the organization's infrastructure CA (BK-A26); the organization is derived from that identity, never from a request field. |
| BK-R11 | A bundle holds policy per route, CRL, device CA chain, registry delta (when the registry is replicated), JWKS of the IdP, and metadata: organization id, monotonically increasing version, `issued`, `nextUpdate`. It is signed (JWS ES256 or COSE) with a key the organization controls or delegated to its control plane. |
| BK-R12 | The gate verifies the signature against a root pinned in its local configuration, refuses a version lower than the one it holds (rollback) and refuses an expired bundle (freeze). |
| BK-R13 | Without a newer valid bundle the gate keeps the last valid one until its `nextUpdate`; after that, `enforce` routes fail closed and an alarm is raised. The grace window has a local maximum. |
| BK-R14 | A local floor applies whatever the bundle says: anti-downgrade (BK-X3) cannot be disabled; switching a route to `monitor` or `off`, or loosening a required proof, needs a second signature from a key held locally by the organization (two-party rule). Tightening needs one signature. |
| BK-R15 | Every bundle change applied is logged locally (version, diff summary, signer) and exported to the SIEM. |
| BK-R16 | Telemetry sent upstream is opt-in, aggregated (counts per route and reason), with opaque identifiers only; never tokens, proofs, cookies, certificates or user identifiers. |
| BK-R17 | The bundle never carries executable code or gate binaries; gate versions change only through the organization's lock and review process (BK-L42, BK-L43). |
| BK-R18 | `policy.posture` (optional): `{"value":"normal"}` or `{"value":"paranoia","owner":ID,"reviewBy":instant}` with `reviewBy` after `issued` and at most 30 days later (reonboard.md BK-O10..O15). Leaving `paranoia` is a loosening (BK-O11, BK-O11a). The gate writes the verified posture to the possessio-l7 runtime layer (`challenge.postureRuntimeRoot`); a failed write is the alarm `cpsync.posture_failed`. `possessio sync sign --posture paranoia --posture-owner ID --posture-review DAYS` signs it. Contract cases `posture-*` and `loosen-*-attack-*`. |

## 3. Acceptance criteria

1. A bundle signed by a key not chained to the pinned root is refused (BK-R12).
2. A replayed older bundle is refused (BK-R12).
3. With the control plane down, the gate keeps serving until `nextUpdate`, then `enforce` routes refuse with an alarm (BK-R13).
4. A bundle that moves a route to `monitor` without the local second signature is refused (BK-R14).
5. Upstream telemetry contains no token, proof, cookie or user identifier (BK-R16).

## 4. Bundle format (`v` 1)

Decisions taken when implementing (2026-11-28): JWS ES256 rather than COSE, because every component of the suite already verifies ES256 JWS and none parses CBOR; the chain to the pinned root is a delegation signed by the root (§4.3), not X.509, so no certificate path building enters the verifier; the local floor lives in the gate's own configuration and never in the bundle (§6).

### 4.1 Envelope

The bundle is a JWS in the general JSON serialization (RFC 7515 §7.2.1), so the control plane signature and the local second signature cover the same bytes:

```json
{"payload":"<base64url of the canonical payload>","signatures":[{"protected":"<base64url of the header>","signature":"<base64url of R||S>"}]}
```

- The envelope has exactly `payload` and `signatures`; each signature has exactly `protected` and `signature` (no unprotected `header`). Between 1 and 4 signatures. At most 1 MiB in all.
- Base64url without padding, strict alphabet. The signature is 64 bytes (R and S of P-256, RFC 7518 §3.4). The signing input is `protected || "." || payload`, as in RFC 7515.
- Protected header, exactly these members: `alg` = `ES256`, `typ` = `possessio-cp+jws`, `role` = `control` or `local`, `kid` = the RFC 7638 thumbprint of `jwk`, `jwk` = the public P-256 key (`kty`, `crv`, `x`, `y` only), and, only for `role` `control`, an optional `dlg` (§4.3). Two signatures with the same `kid` are refused.

### 4.2 Canonical payload

The payload is UTF-8 JSON in the canonical form of RFC 8785 (JCS) restricted to what the bundle needs: member names are ASCII and sorted by code point, no whitespace, strings escaped as ECMAScript `JSON.stringify` does (`\"`, `\\`, `\b`, `\f`, `\n`, `\r`, `\t`, other controls as lowercase `\u00xx`, everything else literal), integers only, in the range ±(2^53 − 1). Fractions, exponents and duplicate names are refused. The verifier re-encodes the parsed payload and refuses it if the bytes differ (`bundle.NOT_CANONICAL`); the digest of a bundle is base64url(SHA-256(payload bytes)).

| Member | Type | Rule |
|---|---|---|
| `v` | integer | `1` |
| `org` | string | `[a-z0-9][a-z0-9-]{0,62}` |
| `version` | integer | ≥ 1, monotonic (BK-R12) |
| `issued`, `nextUpdate` | integer | Unix seconds, `issued` < `nextUpdate` |
| `policy` | object | `antiDowngrade` (must be `true`) and `routes` (list) |
| `crl` | object, optional | `revoked`: list of `x5t#S256` (base64url of 32 bytes) of revoked client certificates |
| `deviceCa` | list, optional | base64 (standard alphabet) DER of CA certificates (basic constraints `CA:TRUE`), at most 16 |
| `jwks` | object, optional | `keys`: P-256 public JWKs with `kty`, `crv`, `x`, `y`, `kid` and optional `alg` (`ES256`) and `use` (`sig`) |
| `registryDelta` | object, optional | `since` (integer ≥ 0) and `revoked` (list of device ids) |

A route has the members of a route of `possessio-gate.json` and nothing else: `id`, `match`, `methods`, `origin`, `backend`, `require` (`dpop`, `dpop+device`, `dpop+device+mtls`, `dbsc`, `dbsc-or-dpop`), `stepUp`, `acr`, `mode` (`enforce`, `monitor`, `off`), `owner`, `setAt`, `expiresAt` (ISO 8601) and `changedBy`. `monitor` and `off` need `owner`, `setAt` and `expiresAt` within 30 days of `setAt` (BK-X4). Route ids are unique.

Any member not listed here, at any level, is refused with `bundle.UNKNOWN_FIELD` (BK-R17): the bundle has no place for code, scripts, images or gate binaries, and a string longer than 8 KiB (16 KiB in `deviceCa`) is refused.

### 4.3 Chain to the pinned root

A `control` signature is trusted when its `kid` is a pinned root, or when its `dlg` is a compact JWS signed by a pinned root with header `{"alg":"ES256","kid":<root thumbprint>,"typ":"possessio-cp-dlg+jwt"}` and canonical payload `{"exp":…,"jwk":{…},"nbf":…,"org":…}`, where `jwk` is the key of the signature, `org` is the organization of the gate and `nbf` ≤ now < `exp`. A `local` signature is trusted when its `kid` is one of the second signers of the floor; it never carries `dlg`. Anything else is `bundle.UNTRUSTED`; a trusted key whose signature does not verify is `bundle.SIGNATURE`.

## 5. Verification

`Verify(bundle, state, floor, now)` is pure and gives `apply`, `unchanged` or `refuse` with a reason. The checks run in this order and the first failure is the reason:

1. Envelope and headers (`bundle.MALFORMED`).
2. Payload: base64url, UTF-8, strict JSON (`bundle.MALFORMED`), canonical form (`bundle.NOT_CANONICAL`).
3. Signatures: every one trusted and valid (`bundle.UNTRUSTED`, `bundle.SIGNATURE`), at least one `control` (`bundle.UNTRUSTED`).
4. Schema (`bundle.UNKNOWN_FIELD`, `bundle.MALFORMED`).
5. Organization: `org` equals the organization derived from the gate's certificate (`bundle.ORG_MISMATCH`, BK-R10).
6. Time: `issued` no more than `skewSeconds` in the future (`bundle.NOT_YET_VALID`); the deadline is min(`nextUpdate`, `issued` + `maxGraceSeconds`), and now ≥ deadline is `bundle.EXPIRED` (BK-R12, BK-R13).
7. Version against the state: lower is `bundle.ROLLBACK`; equal with the same digest is `unchanged`; equal with another digest is `bundle.VERSION_CONFLICT`.
8. Floor: `antiDowngrade` other than `true` is `floor.ANTI_DOWNGRADE`, with any number of signatures; a loosening (§5.1) without a valid `local` signature is `floor.SECOND_SIGNATURE`.

The state is the last applied bundle (version, digest, policy and trust lists). Before the first bundle it is the gate's local configuration, as version 0.

### 5.1 Loosening

A change is a loosening, and needs the second signature, when any of these holds against the state:

- a route is removed, or its `match`, `methods`, `origin` or `backend` changes;
- its `require` is not at least as strong as before, in the order `dpop+device+mtls` > `dpop+device` > `dpop` > `dbsc-or-dpop` and `dbsc` > `dbsc-or-dpop` (`dpop` and `dbsc` are not comparable, so a switch between them is a loosening; `mtls` and `dpop-or-mtls` in place of `dbsc-or-dpop` are a loosening too, because they accept a certificate-bound token with neither DPoP nor a session; the order is the one proved in `formal/PossessioFormal/Suite/RequireOrder.lean`: at least as strong means accepting nothing the previous value refused);
- an entry of `stepUp` disappears, or an `acr` that was set changes;
- its mode goes down (`enforce` > `monitor` > `off`, absent is `enforce`), or stays `monitor` or `off` with a later `expiresAt`;
- a new route is `monitor` or `off`, or overlaps (same or nested path, common methods) an existing route or the default route (`dpop`, `enforce`) without being at least as strict in `require`, `stepUp` and `acr`, or overlaps an existing route with another `origin` or `backend`;
- a certificate is added to `deviceCa` or a key to `jwks` (new trust, BK-U12), or `crl`, `deviceCa` or `jwks`, present in the state, is dropped, or an entry leaves `crl.revoked` (the certificate gets its access back).

A route's destination is its `origin` and its effective `backend`; without the `backend` field the gate uses the route `id`, so the field's absence is never "same destination". A new route whose destination is not fully covered by an existing route with the same destination (or, outside every route, is not the default origin with `backend` `default` written) is indeterminate: the sync state cannot establish equivalence with the local default destination. A change to the published binding of retained JWKS key material (for example its key identifier or metadata) is also indeterminate. So is the first new route on the default origin when every route of the state names another one: it declares a new host, and the gate then stops applying the old routes to that host's other paths and to undeclared hosts, which fall to the default route. These cases need the local second signature, like every loosening, in any posture, `paranoia` included (BK-O11a). Reordering otherwise unchanged JWKS entries does not count as a change.

Other changes, including a new version with the same policy, retain the existing one-signature behavior.

## 6. Local floor

The floor is part of the gate's configuration, never of the bundle: the pinned roots, the second signers (no key is both), `maxGraceSeconds` (1 to 30 days, default 7 days) and `skewSeconds` (default 300). The organization comes from the gate's client certificate: exactly one Organization (O) in its subject, which must satisfy the rule of `org`.

## 7. Implementation

| Part | Where | What |
|---|---|---|
| Verifier | `go/cpsync` (`Verify`), `java/cli` (`dev.possessio.cli.sync.Verifier`) | §5 in the same order with the same reasons; both pass `spec/contract/control-plane-sync-cases.json` (86 cases, `bun tools/contract/generate-sync.ts`) |
| Pull | `cpsync.HTTPFetcher` | `GET` over HTTPS with mTLS and the gate's certificate (BK-R10); the server is checked against the pinned infrastructure CA; no redirects, 1 MiB at most; the organization comes from the certificate's single O |
| Store | `cpsync.Store` | `bundle.json` in the state directory (0700), written to a temporary file, synced and renamed; reloaded and re-verified at start |
| Runner | `cpsync.Runner` | Pull, verify, apply, store, log. Applies the routes in the running gate without restart (`gate.ApplyPolicy`, one atomic pointer); the gate's own parser can still refuse them (`bundle.POLICY_REJECTED`, current policy kept). After the deadline, `enforce` routes refuse with 503 `unavailable.POLICY_STALE` and `cpsync.stale` is raised once; a new valid bundle clears it. On restart the stored bundle goes through today's rule again (integrity, signatures, version, floor, second signature for any loosening). If it is refused for any reason it does not apply, and the gate does not quietly fall back to the looser local file either: the stored CRL revocations and a `paranoia` posture are kept (they only tighten, taken only when the control signature and org still verify), `enforce` routes refuse as with a stale policy, and `cpsync.stored_refused` is raised as an alarm, until the control plane sends a bundle that passes The restart reference is the anchor (`anchor.json`, the last bundle applied with both signatures, verified again against the local file), so a one-signature bundle accepted after it is checked against it, not against the local file. While held, later bundles are checked against that reference plus what the stored bundle tightens (version, `paranoia`, revocations): a rollback or dropping any of them is a loosening and needs both signatures. A missing `bundle.json` when the anchor or the change log shows there was one is held the same way (`store.MISSING`). Routes of the refused stored bundle that only tighten relative to the reference become part of it. While held, the same bundle served again is checked against the reference: the anchor releases the hold, a stored bundle refused for a reason that has passed (clock) is applied, a one-signature loosening stays refused. `bundle.json` is written before `anchor.json`. |
| CRL | `cpsync.CRLExtension` | A gate extension that refuses an allowed request whose client certificate is in `crl.revoked` with 403 `mtls.REVOKED` (restrict only) |
| JWKS | `cmd/possessio-gate` | The IdP JWKS of the applied bundle replaces the local source while present |
| Change log (BK-R15) | `cpsync.ChangeLog`, decision log | `changes.jsonl` in the state directory, one hash-chained line per applied change (version, previous version, digest, diff summary, loosenings, signers); events `cpsync.applied`, `cpsync.loaded`, `cpsync.refused`, `cpsync.stale`, `cpsync.recovered` go into the gate's hash-chained JSON log, which the SIEM collector already reads |
| Telemetry (BK-R16) | `cpsync.Telemetry` | Off unless `telemetry.enabled`; counts per route, decision and reason only, with anything that is not an opaque identifier counted as `other`; sent over the same mTLS |
| Gate wiring | `cmd/possessio-gate` | `POSSESSIO_SYNC_CONFIG` points to a JSON file (`enabled`, `url`, `certFile`, `keyFile`, `serverCaFile`, `stateDir`, `intervalSeconds`, `floor`, `telemetry`; the four paths must be absolute and already clean); without it the gate runs on `possessio-gate.json` alone |
| Compose wiring (BK-CO39) | `deploy/hardening/compose/compose.sync.yaml`, `start.sh`, `service-setup.sh`, `units.sh` | Off by default. `POSSESSIO_SYNC_CONFIG=/etc/possessio/sync/sync.json` in `host.env` (the configuration folder plus `/sync/sync.json`; any other value refuses to start) makes `start.sh` add `compose.sync.yaml`: the gate reads `/etc/possessio/sync` read-only (`sync.json`, certificate, key, server CA, named by those paths) and writes its state to `/var/lib/possessio-sync`, which must be the `stateDir`; that folder is the gate's alone. The console gets only a copy of `bundle.json`, read-only, from `${POSSESSIO_DATA_DIR}/sync-bundle`, and `-sync-bundle` through its entrypoint (the image's own plus the option, so it adds to the production or the enrollment command). The host unit `possessio-sync-bundle.path` re-copies it as user 65532 whenever the gate renames a new one in (`dd` without following links, 1 MiB at most); a bind mount of the file itself would stay on the bundle of when the console started. Every start (install and every update go through it) runs `possessio-gate sync-trust` from the verified gate image, with no network and only the sync folder read-only, and puts `trust.json` in `/etc/possessio/sync-trust` (0644, never with a `d` member); if it fails, start warns, the stack comes up and the screen says `no_trust` |
| CLI | `possessio sync sign`, `delegate`, `verify`; `doctor` | `sign` builds the payload from `possessio-gate.json` (or `--policy`) and refuses what the gate would refuse; `sign --bundle … --second-signer …` adds the local signature to the same payload; `doctor` checks `sync.floor` (pinned root) and `sync.bundle` (accepted, age, `nextUpdate` within 24 h or a quarter of the window) from the `sync` section of `possessio.yaml` |
| Updater | `java/updater` `BundleRollout` | A new bundle walks the canary steps of S-0012 through `Ports.BundlePublisher` (the share of gates that get it); a bundle that changes `deviceCa` or `jwks` is refused for automatic rollout (BK-U12); a regression stops the rollout, opens an incident and pages for a signed next version, since gates refuse a lower one |

Not done: applying `registryDelta` to the registry (it is verified and kept), handing `deviceCa` and the CRL to Envoy (SDS), the control plane server itself, .
