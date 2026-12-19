# Possessio specification

**English** · [Português (Brasil)](README.pt-BR.md) · [Español](README.es.md) · [简体中文](README.zh-Hans.md)

Rules that the client (Swift, Kotlin) and the server (Go, and the JVM integration library) apply identically. Each rule has a vector in
[`vectors/vectors.json`](vectors/vectors.json) when one is possible. Basis: RFC 9449, RFC 8705, RFC 7638, RFC 7515, RFC 2986.

## 1. Key

- **BK-K1** EC P-256, ES256. No other algorithm for DPoP and mTLS keys (the DBSC module also accepts RS256 for browser keys, BK-D6).
- **BK-K2** Non-exportable and in hardware when available (Secure Enclave; StrongBox, then TEE). The protection obtained is exposed (`KeyProtection`).
- **BK-K3** No user authentication per key use.
- **BK-K4** One DPoP key per login session. One mTLS key per certificate generation. Neither reuses the other.

## 2. JWK and thumbprint

- **BK-J1** The header `jwk` has only `kty`, `crv`, `x`, `y`.
- **BK-J2** `x` and `y` are always 32 bytes, with leading zeros (vectors `leadingZeroX`, `leadingZeroY`).
- **BK-J3** `jkt` = base64url(SHA-256(`{"crv":"P-256","kty":"EC","x":"…","y":"…"}`)), RFC 7638 (vectors `thumbprints`, `rfc7638`).

## 3. Proof

- **BK-P1** Header `typ` = `dpop+jwt`, `alg` = `ES256`.
- **BK-P2** Claims: `jti` (new UUID v4 per send), `htm` (upper case), `htu`, `iat` (seconds, corrected clock), `ath` when there is an access token, `nonce` when the server sent one.
- **BK-P3** JOSE R ‖ S signature of 64 bytes; DER converted (vectors `der`).
- **BK-P4** `ath` = base64url(SHA-256(token in ASCII)) (vectors `ath`).
- **BK-P5** `htu`: lower-case scheme and host; default port omitted (443/80); a port with a leading zero (`:0443`, `:08443`) or outside 1–65535 is refused, never normalized; path as sent, without decoding or normalizing slashes; empty path becomes `/`; no query and no fragment; a host ending in a dot (`api.example.com.`) is refused, never normalized (vectors `htu` and `htuInvalid`).

## 4. HTTP client

- **BK-C1** Every send, including a retry, carries a new proof.
- **BK-C2** Nonce stored per origin (scheme + host + port), updated by any response with `DPoP-Nonce`.
- **BK-C3** At most one retry per call: `use_dpop_nonce` (401 with `WWW-Authenticate: DPoP error=…` or 400 with a JSON body), or `invalid_dpop_proof` when the response `Date` moved the clock beyond the threshold (default 5 s).
- **BK-C4** `invalid_token` and other errors are not retried by the library.
- **BK-C5** With DPoP on, redirects are not followed.
- **BK-C6** A non-replayable body (stream, one-shot) disables the retry.
- **BK-C7** `Authorization: DPoP <token>` with DPoP; `Bearer` without. A `DPoP` header from the caller is always replaced.
- **BK-C8** SPKI pinning per host with at least 2 pins (current key and an offline backup). A failure becomes a typed error carrying the host (`PossessioError.pinning`, `PinningFailureException`), distinct from a network error.
- **BK-C9** The server clock offset is exposed. A TLS failure caused by the certificate dates becomes a typed device-clock error (`deviceClockSuspect`, `DeviceClockException`); the app does not delete the identity or ask for login because of it. The classification is explicit, from the chain dates against the device clock, and takes priority over "untrusted certificate": with custom pinning iOS only returns `-999 cancelled` and Android only "trust anchor not found".

## 5. mTLS

- **BK-M1** The identity is read on every handshake; swapping the identity and calling `resetConnections` makes the next connection use the new certificate.
- **BK-M2** Without an identity, the handshake continues without a certificate; a server that requires mTLS refuses it.
- **BK-M3** `x5t#S256` = base64url(SHA-256(certificate DER)); from a hexadecimal hash (XFCC) it is the same conversion (vector `certificate`).
- **BK-M4** PKCS#10 CSR with an empty subject (or only CN), P-256 SPKI, empty attributes and `ecdsa-with-SHA256`; accepted by `openssl req -verify`.
- **BK-M5** Certificate renewal: only from `renewAfter`; exponential backoff with a cap and jitter between failures; `Retry-After` from 429/503 honored; never wait beyond `notAfter`; an expired certificate requires a new enrollment.

## 6. Server validation

In order, with the rejection reason in parentheses:

1. exactly one DPoP header, up to 8 KiB (`MISSING`, `MULTIPLE`, `MALFORMED`);
2. JWT with three base64url parts, strict JSON header and payload (no duplicate members, `\u` escapes with exactly four hex digits), no `crit` (`MALFORMED`);
3. `typ` and `alg` (`TYP`, `ALG`);
4. public P-256 `jwk`, no `d`, 32 bytes in canonical base64url (no padding, zero trailing bits), point on the curve (`JWK`); signature (`SIGNATURE`);
5. `htm` and `htu`, comparing both URLs normalized by BK-P5 (`HTM`, `HTU`);
6. integer `iat` within [now − max age, now + skew] (`IAT`);
7. `nonce` valid when required, or when present with a verifier (`NONCE`, answers `use_dpop_nonce`);
8. `jti` of 8 to 128 characters (`MALFORMED`);
9. `ath` equal to the received token (`ATH`) and `jkt` equal to `cnf.jkt` (`JKT_MISMATCH`), before recording the `jti`;
10. `jti` not seen before for this `jkt` within the window (`JTI`).

- **BK-S1** Anti-downgrade: `cnf.jkt` requires the DPoP scheme and a proof from the same key; `cnf.x5t#S256` requires the same certificate. Holds in every rollout phase.
- **BK-S2** Responses: 401 `WWW-Authenticate: DPoP error="invalid_dpop_proof"|"use_dpop_nonce"|"invalid_token", algs="ES384 ES256"`; 400 `{"error":"…"}` at the token endpoint.
- **BK-S3** The expected `htu` is the public URL, rebuilt from configuration or from the trusted edge's headers.
- **BK-S4** Logs carry the `jkt` and the reason; never the proof or the token.
- **BK-S5** Server-side device binding (recommended pattern): with DPoP mandatory, the proof's `jkt` must be registered for an active device of the same `sub`; a presented certificate must be the registered one. `cnf.x5t#S256` in the token is an optional extra layer and, when present, is still under BK-S1.
- **BK-S6** Stateless nonce `<kid>.<window>.<HMAC>`; the current key issues and previous keys still validate, so rotation does not break clients holding a nonce.
- **BK-S7** Access token verified against a JWKS with several keys; an unknown `kid` triggers a rate-limited refetch; a failed fetch keeps the known keys; nothing is ever accepted without a key.
- **BK-S8** Every server implementation passes the cases in [`contract/`](contract/README.md) with the same rejection reasons.
