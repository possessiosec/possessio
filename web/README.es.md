# @possessio/web

[English](README.md) · [Português (Brasil)](README.pt-BR.md) · **Español** · [简体中文](README.zh-Hans.md)

DPoP (RFC 9449) para el navegador, con una clave WebCrypto que JavaScript no puede exportar. Reglas: [`spec/bindings.es.md` §3](../spec/bindings.es.md) (`BK-B20..B29`).

## Qué garantiza y qué no

| | |
|---|---|
| Proof DPoP por petición, nonce por origen, un reintento, sin redirecciones | Sí, los mismos vectores que los otros SDK y el servidor |
| Clave que los scripts de la página no pueden leer (`extractable: false`, guardada en IndexedDB) | Sí |
| Clave en hardware | **No.** El navegador la guarda en el perfil, normalmente en software. `protection` es `browser`. |
| mTLS con clave del dispositivo | **No.** Una página no puede. |
| Atestación de app o de dispositivo | **No.** |
| Sesión atada al equipo | Con **DBSC**, que hace el propio navegador; el lado del servidor es `possessio-dbsc` y el gate. |
| Passkey | Auxiliares sobre WebAuthn (`passkeyRegister`, `passkeyAuthenticate`). |

Un `jkt` de la Web ata los tokens a la sesión del navegador; nunca registra un dispositivo.

## Uso

```ts
import { PossessioWebClient, WebSession } from "@possessio/web";

const session = new WebSession();                 // IndexedDB
const { jkt } = await session.startSession();     // en el login: envíe jkt como dpop_jkt
const api = new PossessioWebClient({ allowedOrigins: ["https://api.example.com"], session });

const res = await api.fetch("https://api.example.com/v1/accounts", { accessToken });
await session.endSession();                       // en el logout
```

Una API en otro origen debe permitir en CORS las cabeceras de petición `DPoP` y `Authorization` y exponer `DPoP-Nonce`, `WWW-Authenticate` y `Date`.

Si el navegador borró su almacenamiento, `fetch` falla con `keyLost`: lleve al usuario al login. Nunca mantenga tokens viejos con una clave nueva.

## Pruebas

`bun test` ejecuta los vectores de `spec/vectors`. `bun run test:browser` comprueba en un Chromium real (Playwright) que la clave sobrevive a una recarga, no se puede exportar y firma proofs que verifican.
