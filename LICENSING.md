# Licensing

[English](LICENSING.md) · [Português (Brasil)](LICENSING.pt-BR.md)

Possessio is open source under two licenses, chosen by path. Decision: [S-0049](spec/suite/adr/S-0049-agpl-and-activation.md).

| Path | License | Why |
|---|---|---|
| `swift/`, `Package.swift`, `kotlin/`, `web/`, `bindings/` (iOS, Android, browser, React Native, Flutter SDKs) | [Apache-2.0](LICENSES/Apache-2.0.txt) | These ship inside your app. Apache-2.0 lets you use them in a closed-source app and in the app stores. |
| Root Gradle build files (`build.gradle.kts`, `settings.gradle.kts`, `gradle.properties`, `gradle/`, `gradlew*`) | [Apache-2.0](LICENSES/Apache-2.0.txt) | They build the Android and JVM SDKs. |
| Everything else: the gate, `go/`, the JVM integration (`java/`), `deploy/`, `tools/`, `spec/`, `formal/`, docs | [AGPL-3.0-only](LICENSES/AGPL-3.0-only.txt) (also in [`LICENSE`](LICENSE)) | Server-side code. Changes made by whoever runs it as a network service come back to everyone. |

Each source file carries an `SPDX-License-Identifier` header; it wins over this table. The CI check (`tools/ci/policy.ts`) blocks a file whose header does not match its path.

## What AGPL-3.0 asks of you

- Running the gate and the server components **unmodified** costs nothing and asks nothing beyond keeping the notices.
- If you **modify** an AGPL component and let users interact with it over a network (the gate in front of your API does that), section 13 asks you to offer those users the source of your modified version. Configuration files, policies and your own backend that talks to the gate over HTTP are not modifications of the gate.
- The JVM libraries (`possessio-server`, `possessio-keycloak`, `possessio-context`, the passkey verifier) are also AGPL-3.0-only. Linking them into your own server makes a combined work; read section 13 with your counsel before doing that, or put the gate in front instead.

## Protection is never switched off by the license

The paid service (intelligence feed and rules, signed updates, managed console, SLA) is activated by a signed license token that the gate checks offline. If the token expires or a limit is exceeded, the gate keeps enforcing exactly as before; it only warns and stops receiving the paid feed and updates. See [spec/suite/licensing.md](spec/suite/licensing.md).

## Trademark

Neither license covers the "Possessio" name or logo. See [NOTICE](NOTICE).
