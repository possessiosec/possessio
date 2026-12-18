# Legacy cookie hardening at the edge (`BK-CK`)

**English** · [Português (Brasil)](cookie-flags.pt-BR.md)

Decision: [S-0065](adr/S-0065-cookie-flags.md). Code: `go/cookieflags/`. Tests: `go/cookieflags/cookieflags_test.go`.
Lean: `formal/PossessioFormal/Suite/CookieFlags.lean`.

## 1. Why

Many legacy web applications set their session cookie without `Secure`, `HttpOnly` or `SameSite`. A script injected
into the page then reads the session, a request from another site carries it, and a plain-HTTP hop exposes it. RFC
6265bis defines the attributes and how browsers treat them. The edge sees every `Set-Cookie` on its way to the
browser and can add what is missing without touching the application or the customer: the customer keeps using the
same site or app, nothing to install, no new prompt.

## 2. Rules

| ID | Rule |
| --- | --- |
| BK-CK01 | The `cookies` block: `mode` (`off`, `observe` default, `enforce`), `secure` (default true), `httpOnly` (default true), `sameSite` (`lax` default, `strict`, or `keep` to add nothing), `paths` (exact path or prefix ending in `/`; empty covers every path), `exempt` (cookie name → list of `secure`, `httpOnly`, `sameSite`). Unknown members, `sameSite` `none` and any other value are refused. |
| BK-CK02 | A missing attribute is appended at the end of the `Set-Cookie`. The cookie name, its value and every attribute the application wrote stay byte for byte. |
| BK-CK03 | `Secure` is added when `secure` is on, and always when the cookie says `SameSite=None` without `Secure` (the browser would drop it, RFC 6265bis §5.6), even if the cookie is exempt from `Secure`. |
| BK-CK04 | `observe` never changes a response; it reports, per cookie name, what `enforce` would add. Cookie values are never reported. |
| BK-CK05 | `exempt` keeps the attribute out of the named cookie: `httpOnly` for a cookie the page's JavaScript reads (CSRF token), `sameSite` for a cookie that must come back in a cross-site POST (payment or identity provider return). |
| BK-CK06 | Only the configured paths are touched, so hardening goes route by route: observe, read the report, exempt what needs it, enforce. |
| BK-CK07 | A `__Host-` cookie without `Secure`, `Path=/` and no `Domain`, a `__Secure-` cookie without `Secure`, and a malformed `Set-Cookie` are reported; the edge only adds `Secure` and never rewrites `Path` or `Domain`. A malformed one is left as is. |
| BK-CK08 | A `SameSite` value the application chose is never changed, not even to a stricter one. |

## 3. Where it runs

The package is a pure function over the response's `Set-Cookie` list. It runs in the edge's response-header
processor, the same one that adds the adaptive CSP (S-0054, adaptive CSP); until that processor is in the
main branch, the package and its tests are in place and the policy is not wired to traffic.

## 4. Threats

| ID | Threat | Mitigation | Rules | Risk |
| --- | --- | --- | --- | --- |
| ST-920 | Hardening breaks the legacy application: a script stops reading its CSRF cookie, a payment return loses the session | `observe` by default, path by path, exemptions per cookie and attribute, chosen `SameSite` never changed | BK-CK04, BK-CK05, BK-CK06, BK-CK08 | Low |
| ST-921 | The session cookie is read by an injected script, sent from another site or over plain HTTP | `HttpOnly`, `SameSite=Lax` and `Secure` added at the edge | BK-CK02, BK-CK03 | Low |
| ST-922 | The rewrite corrupts the cookie (value changed, attribute duplicated) and logs the customer out | Name, value and existing attributes kept byte for byte; only missing attributes appended; malformed cookies untouched | BK-CK02, BK-CK07 | Low |
| ST-923 | The observation report leaks session values into logs | Only the cookie name and the attributes; never the value | BK-CK04 | Low |

## 5. Not covered

- Renaming cookies to the `__Host-` prefix: it changes the name the application reads.
- `Partitioned` (CHIPS): only meaningful for third-party cookies, which a protected application does not set.
- Cookies written by JavaScript (`document.cookie`): they never pass the edge as `Set-Cookie`.
