# @possessio/web

[English](README.md) · **Português (Brasil)** · [Español](README.es.md) · [简体中文](README.zh-Hans.md)

DPoP (RFC 9449) para o navegador, com uma chave WebCrypto que o JavaScript não consegue exportar. Regras: [`spec/bindings.pt-BR.md` §3](../spec/bindings.pt-BR.md) (`BK-B20..B29`).

## O que garante e o que não garante

| | |
|---|---|
| Proof DPoP por requisição, nonce por origem, uma repetição, sem redirect | Sim, os mesmos vetores dos outros SDKs e do servidor |
| Chave que script da página não lê (`extractable: false`, guardada no IndexedDB) | Sim |
| Chave em hardware | **Não.** O navegador a guarda no perfil, em geral em software. `protection` é `browser`. |
| mTLS com chave do aparelho | **Não.** Uma página não consegue. |
| Atestação de app ou de aparelho | **Não.** |
| Sessão presa ao computador | Pelo **DBSC**, que o próprio navegador faz; o lado do servidor é o `possessio-dbsc` e o gate. |
| Passkey | Auxiliares sobre o WebAuthn (`passkeyRegister`, `passkeyAuthenticate`). |

Um `jkt` da Web prende os tokens à sessão do navegador; nunca registra um aparelho.

## Uso

```ts
import { PossessioWebClient, WebSession } from "@possessio/web";

const session = new WebSession();                 // IndexedDB
const { jkt } = await session.startSession();     // no login: mande o jkt como dpop_jkt
const api = new PossessioWebClient({ allowedOrigins: ["https://api.example.com"], session });

const res = await api.fetch("https://api.example.com/v1/accounts", { accessToken });
await session.endSession();                       // no logout
```

API em outra origem precisa liberar no CORS os cabeçalhos de requisição `DPoP` e `Authorization` e expor `DPoP-Nonce`, `WWW-Authenticate` e `Date`.

Desafio anti-robô do gate: um `429` com `possessio-challenge: pow …` é resolvido pelo SDK (até `maxChallengeBits`, padrão 22) e repetido uma vez; o `possessio-pass` fica guardado por origem. Para isso o CORS também precisa liberar `possessio-pow`, `possessio-pass` e `possessio-behavior` e expor `possessio-challenge` e `possessio-pass`. A opção `behavior` aceita uma nota de 0 a 1 de uma biblioteca do navegador que você escolhe e fixa (por exemplo o `bot-signal`); só a nota sai do navegador e o gate só a registra ([`bot-score.pt-BR.md`](../spec/suite/bot-score.pt-BR.md)).

Se o navegador limpou o armazenamento, o `fetch` falha com `keyLost`: leve o usuário ao login. Nunca mantenha tokens antigos com chave nova.

## Testes

`bun test` roda os vetores de `spec/vectors`. `bun run test:browser` confere num Chromium de verdade (Playwright) que a chave sobrevive a um recarregamento, não pode ser exportada e assina proofs que verificam.
