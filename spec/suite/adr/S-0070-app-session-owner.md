# S-0070 · The application's session belongs to the first user who proved possession with it

**English** · [Português (Brasil)](S-0070-app-session-owner.pt-BR.md)

- Status: **proposed** 2026-12-17; awaiting the maintainer's acceptance
- Context: on token routes the gate forwards the legacy application's session cookie without reading it. A customer with valid credentials of their own could add another customer's stolen cookie and be served as them, in every mode. The legacy lab already recorded the case as a known limit (L1).
- Decision: [app-session.md](../app-session.md), `BK-AS01..AS08`. The operator names the session cookies in `appSessions`; the first user who passes with proof owns the session, and afterwards only that user's proof carries it. The rule runs last, only refuses, and treats a silent store as a refusal. Off without the block.
- Rejected alternatives: learning the owner from the application's `Set-Cookie` (the gate never sees responses, and a login answer does not say who the application thinks the user is); replacing the cookie with one of the gate's (it changes what the backend receives and needs a response processor); requiring `dbsc` on every route (native clients have no such session).
- Consequences: one Redis round trip per request that carries a declared cookie, two on the first use; the Redis user of the gate gains `GETEX` on one new key pattern, so an existing installation updates that file before turning the block on.
- Residual risk: first use wins (ST-1094).
