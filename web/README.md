# @possessio/web

**English** · [Português (Brasil)](README.pt-BR.md) · [Español](README.es.md) · [简体中文](README.zh-Hans.md)

DPoP (RFC 9449) for the browser, with a WebCrypto key that JavaScript cannot export. Rules: [`spec/bindings.md` §3](../spec/bindings.md#3-web-possessioweb) (`BK-B20..B29`).

## What it guarantees, and what it does not

| | |
|---|---|
| DPoP proof per request, nonce per origin, one retry, no redirects | Yes, same vectors as the other SDKs and the server |
| Key that page script cannot read (`extractable: false`, kept in IndexedDB) | Yes |
| Key in hardware | **No.** The browser keeps it in the profile, usually in software. `protection` is `browser`. |
| mTLS with a device key | **No.** A page cannot do it. |
| App or device attestation | **No.** |
| Session bound to the computer | Through **DBSC**, which the browser does itself; the server side is `possessio-dbsc` and the gate. |
| Passkey | Helpers around WebAuthn (`passkeyRegister`, `passkeyAuthenticate`). |

A Web `jkt` binds tokens to the browser session; it never registers a device.

## Use

```ts
import { PossessioWebClient, WebSession } from "@possessio/web";

const session = new WebSession();                 // IndexedDB
const { jkt } = await session.startSession();     // at login: send jkt as dpop_jkt
const api = new PossessioWebClient({ allowedOrigins: ["https://api.example.com"], session });

const res = await api.fetch("https://api.example.com/v1/accounts", { accessToken });
await session.endSession();                       // at logout
```

A cross-origin API must allow the `DPoP` and `Authorization` request headers in CORS and expose `DPoP-Nonce`, `WWW-Authenticate` and `Date`.

Gate anti-bot challenge: a `429` with `possessio-challenge: pow …` is solved by the SDK (up to `maxChallengeBits`, default 22) and retried once; `possessio-pass` is kept per origin. For this, CORS must also allow `possessio-pow`, `possessio-pass` and `possessio-behavior` and expose `possessio-challenge` and `possessio-pass`. The `behavior` option takes a 0 to 1 score from a browser library you choose and pin (for example `bot-signal`); only the score leaves the browser and the gate only records it ([`bot-score.md`](../spec/suite/bot-score.md)).

If the browser cleared its storage, `fetch` fails with `keyLost`: send the user to login. Never keep old tokens with a new key.

## Tests

`bun test` runs the vectors in `spec/vectors`. `bun run test:browser` checks in a real Chromium (Playwright) that the key survives a reload, cannot be exported and signs proofs that verify.
