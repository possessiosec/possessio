# S-0065 · Legacy cookie hardening at the edge (RFC 6265bis)

**English** · [Português (Brasil)](S-0065-cookie-flags.pt-BR.md)

- Status: **proposed** 2026-12-10 (the maintainer set adoption phases for open standards, all transparent to the customer; cookie hardening is phase 2: high adoption, medium gain); awaiting the maintainer's acceptance
- Context: legacy web applications often set the session cookie without `Secure`, `HttpOnly` or `SameSite`. The gate decides on requests and never saw the responses; nothing at the edge corrected the cookies.
- Decision: [cookie-flags.md](../cookie-flags.md), `BK-CK01..CK08`. (1) A pure package that appends the missing attributes to each `Set-Cookie` and never changes name, value or an attribute the application wrote; (2) `observe` by default, path by path, exemptions per cookie and attribute; (3) it runs in the edge's response-header processor, next to the adaptive CSP (S-0054).
- Rejected alternatives: putting it in the WAF's ext_proc (the WAF must not change traffic, `mutation_rules.disallow_all`, and the battery checks it); rewriting `SameSite` values the application chose (breaks payment and login returns); renaming cookies to `__Host-` (the application reads the old name); a separate response processor just for cookies (one more hop per response).
- Consequences: no new reason codes; observation findings carry the cookie name and attributes only. Threats ST-920..ST-923. Lean: `Suite/CookieFlags.lean`.
- Residual risk: cookies set by JavaScript never pass the edge; until the response processor of S-0054 is in the main branch, the policy is not applied to traffic.
