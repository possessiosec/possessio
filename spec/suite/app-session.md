# Owner of the application's session

**English** · [Português (Brasil)](app-session.pt-BR.md)

Decision: [S-0070](adr/S-0070-app-session-owner.md). Code: `go/gate/appsession.go`. Model: `formal/PossessioFormal/Suite/AppSession.lean`.

## 1. The problem

A legacy application keeps its own session in a cookie the gate cannot read. On a token route the gate verifies the token and the proof of the caller and forwards the cookie untouched. A customer of the same application, with an account, a device and a key of their own, can therefore send their own valid credentials together with somebody else's stolen cookie: the gate verifies the thief, and the application serves the victim. The mode of the route makes no difference. In a relaxed mode the cookie alone is enough.

Routes with a bound browser session (`dbsc`) do not have this gap: the bound session is registered for the application's cookie and the gate asks for its proof whenever that cookie appears ([S-0009](adr/S-0009-dbsc-terminated-at-gate.md)).

## 2. Configuration

```json
"appSessions": { "cookies": ["PHPSESSID", "connect.sid"], "ttlSeconds": 86400 }
```

`cookies` takes 1 to 8 names, as the application writes them. `ttlSeconds` goes from 300 to 2592000, 86400 by default; it must not be shorter than the application's own idle time. Without the block the rule is off. The block lives in the local file of the gate and the control plane cannot change it.

## 3. Rules

- **BK-AS01** The first user who presents a declared session and passes with everything the route requires, including proof of the key, becomes its owner. From then on the session is forwarded only with the proof of that user, in every mode.
- **BK-AS02** The rule only refuses. It runs after the decision and after the extensions and never turns a refusal into a pass.
- **BK-AS03** If the store of owners does not answer, a request that carries a declared session gets 503 in every mode.
- **BK-AS04** Spellings that some backend reads as the same cookie share one owner: letter case, percent-encoding at any depth, quotes, spaces, the characters PHP replaces in names, the two base64 alphabets, and the node suffix of `JSESSIONID`. The same name with two different values is refused.
- **BK-AS05** A declared name in the path (`;jsessionid=`) or in the query is refused: some backends read the session from there.
- **BK-AS06** A request that passes only because the route is relaxed never becomes an owner, and a refused request becomes the owner of nothing.
- **BK-AS07** The owner is kept for `ttlSeconds` and every use renews it. The store holds only hashes of the cookie and of the subject, in Redis under `possessio:appsess:`; the gate's Redis user needs `+getex` and that key pattern.

| Reason | Status | When |
|---|---|---|
| `session.OTHER_SUBJECT` | 403 | the session belongs to another user |
| `session.PROOF_REQUIRED` | 401 | the session has an owner and the request proves nobody |
| `session.AMBIGUOUS` | 401 | one name, two values |
| `session.OUTSIDE_COOKIE` | 401 | the session name in the path or query |
| `unavailable.SESSION_OWNERS` | 503 | the store did not answer |

## 4. What it does not cover

- **BK-AS08** The rule learns on first use. A cookie stolen before its owner has used it with a proof goes to whoever arrives first. If that is the thief, the owner is refused with `session.OTHER_SUBJECT`, which is a signal to investigate.
- A session the application reads from somewhere else (a body field, a header of its own) must be declared elsewhere or not exist.
- Two people who sign in to the application from the same browser without the application changing its cookie: the second one is refused until the cookie is cleared. Applications that renew the session at login, as they should, are not affected.
- A user who has no device yet is not protected by this rule, because nothing they send can prove who they are.

## 5. Threats

| ID | Boundary | STRIDE | Threat | Control | Rules | L×I | Risk |
|---|---|---|---|---|---|---|---|
| ST-1090 | TB1 → TB3 | S, E | A customer with valid credentials of their own adds the stolen application cookie of another customer and is served as them | The session has one owner, the first user who proved possession with it; another user is refused in every mode | BK-AS01, BK-AS06 | 4×5 | Critical → Low after first use |
| ST-1091 | TB1 → TB3 | S | The stolen cookie is sent alone on a route in `monitor` or `off` | A session with an owner needs the owner's proof in every mode | BK-AS01 | 4×4 | High → Low after first use |
| ST-1092 | TB1 | T | The cookie is respelled so that the backend reads the same session and the gate another one, or sent in the path or query | One reading for all known spellings, refusal of two values and of the name outside the cookie | BK-AS04, BK-AS05 | 3×4 | High → Low |
| ST-1093 | TB4 | D | Redis is taken down so that sessions lose their owners | No answer is a refusal, never "no owner" | BK-AS03 | 2×4 | Medium |
| ST-1094 | TB1 → TB3 | S, D | The thief uses the cookie before its owner does and becomes the owner | Accepted limit; the owner's refusal is recorded with its own reason | BK-AS08 | 2×5 | High |

## 6. Evidence

Tests in `go/gate/appsession_test.go`. The model's theorems include the attack itself (`stolen_session_refused`) and the accepted limit (`first_proven_user_wins_even_if_thief`); 1,200 recorded sequences tie it to the code. The legacy lab runs the attack against an unmodified PHP application with and without the block (cases L1 and K2, `POSSESSIO_LAB_APP_SESSIONS=off`).
