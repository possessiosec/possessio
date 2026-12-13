# @possessio/react-native

[English](README.md) · **Português (Brasil)** · [Español](README.es.md) · [简体中文](README.zh-Hans.md)

Camada fina sobre os SDKs nativos da Possessio. A chave é criada e usada no Swift ou no Kotlin; o JavaScript só envia a requisição e lê a resposta. Regras: [`spec/bindings.pt-BR.md` §2](../../spec/bindings.pt-BR.md) (`BK-B1..B13`).

## O que garante

- Chave não exportável no Secure Enclave, StrongBox ou TEE. O JS vê `jkt` e `protection`, nunca a chave nem um proof.
- mTLS e DPoP **só pelo `Possessio.fetch`**. O `fetch` global, `XMLHttpRequest`, `<Image>`, `WebSocket` e WebView não apresentam o certificado e não assinam proofs.
- App Attest (iOS) e Key Attestation (Android), ligados à sessão (`BK-B8`).
- Passkeys pelo AuthenticationServices e pelo Credential Manager.

Expo só funciona com development build ou prebuild. Sem o módulo nativo, toda chamada falha com `nativeModuleMissing`; nada cai para o `fetch`.

## Configuração nativa (as origens permitidas ficam aqui)

iOS, no `AppDelegate`:

```swift
import PossessioBridge
PossessioModule.configure(PossessioBridge(configuration: try PossessioBridgeConfiguration(
    allowedOrigins: ["https://api.example.com"],
    sessionKeys: KeychainSessionKeys(service: "com.example.app.dpop"),
    mtlsNamespace: "com.example.app.mtls",
    attestor: AppAttestAttestor())))
```

Android, no `MainApplication.onCreate`:

```kotlin
PossessioModule.bridge = PossessioAndroid.bridge(this, listOf("https://api.example.com"), "com.example.app") { currentActivity() }
```

O Gradle do app precisa de `mavenLocal()` em `allprojects.repositories` enquanto a ponte só estiver no Maven local, e de `compileSdk` 37 (exigido pelo `okhttp-android`). Para falar com um servidor de teste de raiz própria, use `network_security_config` só no build **debug** do app, nunca no SDK.

## Uso

```ts
import { Possessio } from "@possessio/react-native";

const { jkt } = await Possessio.startSession();   // no login: mande o jkt como dpop_jkt
const res = await Possessio.fetch("https://api.example.com/v1/accounts", { accessToken });
const body = await res.json();
```

## Estado

A camada JS passa nos casos de contrato da ponte (`bun test`). O módulo iOS rodou no Simulador e num iPhone; o Android, em emuladores API 35 e API 28 (sem StrongBox, então `protection` é `software`). O pod do iOS puxa o pacote Swift por `POSSESSIO_SWIFT_PACKAGE_URL`, e o Android usa o `possessio-android-bridge` do Maven (local até a publicação).
