# S-0003 · Modes per route, enforce by default, monitor expires

**English** · [Português (Brasil)](S-0003-modes-and-anti-downgrade.pt-BR.md)

- Status: **accepted** by the maintainer on 2026-11-27 · proposed 2026-11-27
- Context: existing clients cannot all be upgraded at once, so adoption needs a period where unbound requests still pass and are measured. A monitor mode left on indefinitely is, however, the protection switched off. The DBSC module already chose `enforce` as default with an explicit `monitor`.
- Decision: every route is `off`, `monitor` or `enforce`; the default is `enforce`. `monitor` and `off` need an owner and an expiry (≤ 30 days) and turn into `enforce` when it passes, with alarms before. In every mode, anything bound (a token with `cnf`, a registered device, a bound DBSC session) is refused without its proof. The mode is server configuration only (BK-X1..X6).
- Rejected alternatives: `monitor` as default (fails open by omission); a global mode switch (one flag turns off the whole estate); client-signalled capability (attacker chooses the weaker path).
- Consequences: an expired `monitor` can break clients that never upgraded, which is intended and visible through alarms; rollout plans must schedule expiry renewals consciously.
