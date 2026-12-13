# S-0009 · DBSC terminated at the gate for legacy web apps

**English** · [Português (Brasil)](S-0009-dbsc-terminated-at-gate.pt-BR.md)

- Status: **accepted** by the maintainer on 2026-11-27 · proposed 2026-11-27
- Context: a finished web app issues its own session cookie and will not be changed to speak DBSC. Almost all of DBSC is server-side and fits the gate.
- Decision: the gate watches the app's login responses, adds DBSC registration when the app sets its session cookie, links `hash(app cookie)` to the DBSC session and key, and requires the short DBSC cookie on protected paths; the app cookie alone never authorizes a protected path in `enforce`, nor in `monitor` once bound. Unsupported browsers are detected by behavior (BK-D10..D42).
- Rejected alternatives: changing the app (out of the suite's premise); a browser extension (not deployable to customers); detecting support by `User-Agent` (spoofable).
- Consequences: the gate must see login responses (it sits on the response path); DBSC browser support is limited today (**probable**: mainly Chrome on desktop), so `monitor` measurement comes first; the pinned draft version may change wire names (BK-D41).
