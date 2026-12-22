# possessio-keycloak

**English** · [Português (Brasil)](README.pt-BR.md)

Keycloak 26.x extensions for the Possessio suite (decision [S-0004](../../spec/suite/adr/S-0004-idp-extensions-minimal.md), rules [`BK-I*`](../../spec/suite/idp.md)). One JAR for `providers/`; each piece is enabled on its own.

| Piece | Provider id | Rules |
|---|---|---|
| Client certificate only from a signed edge assertion (`Possessio-Edge-Cert`); raw `x-ssl-client-cert`, `ssl-client-cert` and XFCC are ignored | `x509cert-lookup` → `possessio` | BK-I10..I14 |
| Device binding at `/token` (code and refresh): asks the gate whether the DPoP key belongs to an active device of the user | `client-policy-executor` → `possessio-device-binding` | BK-I20..I24, BK-I50 |
| Enrollment-only scope for unknown keys, fail closed; records the `jkt` on the session | `protocol-mapper` → `possessio-binding-scope` | BK-I21, BK-I25 |
| Revocation events to the registry (logout, user disabled or deleted, credential removed, password changed) | `eventsListener` → `possessio-revocation` | BK-I40, BK-I42..I44 |
| "Device revoked" from the registry ends the matching sessions and their refresh tokens | `realm-restapi-extension` → `possessio-events` | BK-I41, BK-I45 |

Not in this module: the passkey authenticator (BK-I30..I33, with `possessio-passkey`) and enrollment, which stays outside the IdP (BK-I51).

## Build

```sh
./gradlew :possessio-keycloak:providerJar   # java/keycloak/build/libs/possessio-keycloak-provider.jar
```

The provider JAR carries `possessio-server` (no other dependency). Keycloak classes are `compileOnly`.

## Configure

Server options (`kc.sh build`/`start` or `conf/keycloak.conf`):

```sh
--spi-x509cert-lookup--provider=possessio
--spi-x509cert-lookup--possessio--jwks-file=/opt/keycloak/conf/edge-jwks.json   # or --...--jwks-url=https://… (fetched in the background)
--spi-x509cert-lookup--possessio--issuer=https://edge.example.com             # optional

--spi-client-policy-executor--possessio-device-binding--gate-url=https://gate.internal.example.com
--spi-client-policy-executor--possessio-device-binding--gate-keys=k2:<base64url 32+ bytes>,k1:<previous>
--spi-client-policy-executor--possessio-device-binding--gate-keystore=/opt/keycloak/conf/gate-client.p12   # mTLS, optional with gate-keys
--spi-client-policy-executor--possessio-device-binding--gate-truststore=/opt/keycloak/conf/gate-ca.p12

--spi-events-listener--possessio-revocation--webhook-url=https://registry.internal.example.com/v1/idp-events
--spi-events-listener--possessio-revocation--webhook-keys=k2:<base64url>       # and/or webhook-keystore / webhook-truststore
--spi-events-listener--possessio-revocation--attempts=8 --spi-events-listener--possessio-revocation--base-delay-ms=1000

--spi-realm-restapi-extension--possessio-events--keys=r1:<base64url>          # keys the registry signs with
```

In the realm:

1. Mobile client: public, PKCE `S256`, `dpop.bound.access.tokens=true`, no certificate-bound tokens (BK-I23). Add the protocol mapper **Possessio device binding scope** (`enroll-scope`, default `enroll`).
2. Client policy: profile with executor `possessio-device-binding` (`allow-enrollment`), policy with a condition that selects the mobile client (for example a client role).
3. Events: add the listener `possessio-revocation`; turn on admin events with "Include representation" so "user disabled" is seen.
4. Network: Keycloak reachable only through the edge (BK-I13); `possessio-events` reachable only from the registry.

Failure behaviour: no gate configured, gate down, slow (> 500 ms) or answering anything unexpected means no token. Keycloak 26.x answers a refused authorization-code exchange with `400 invalid_grant` whatever the executor asks, so the reason is in `error_description` (`device binding unavailable`, `device not registered`, `device not allowed`); a refused refresh keeps the 503.

## Tests

- Unit: `./gradlew :possessio-keycloak:test` (no Keycloak needed).
- End to end against a real Keycloak (zip distribution, no Docker): `python3 -I java/keycloak/e2e/run.py <keycloak dir> <provider jar>`; needs JDK 21, `keytool`, Python with `cryptography` and `requests`. It starts a fake gate and registry over HTTPS with signed bodies and checks the acceptance criteria of `idp.md` §3 (1, 2 and 4).

| Keycloak | Unit | End to end |
|---|---|---|
| 26.8.4 | pass | 28/28 |
| 26.8.3 (JAR built against 26.8.4) | pass | 28/28 |

Minimum supported server: 26.8.3. Older versions let a user who signs in through an external identity provider (identity brokering) take over any local account of the realm ([CVE-2026-127227](https://www.keycloak.org/2026/12/keycloak-2683-released)); the Possessio image ships 26.8.4.

The SPIs used are marked internal by Keycloak (`KC-SERVICES0047` at start); each release re-runs the end-to-end test on the two latest 26.x.
