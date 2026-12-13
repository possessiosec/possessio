# @possessio/react-native

**English** · [Português (Brasil)](README.pt-BR.md) · [Español](README.es.md) · [简体中文](README.zh-Hans.md)

A thin layer over the native Possessio SDKs. The key is created and used in Swift or Kotlin; JavaScript only sends the request and reads the response. Rules: [`spec/bindings.md` §2](../../spec/bindings.md#2-native-bindings-react-native-and-flutter) (`BK-B1..B13`).

## What it guarantees

- Non-exportable key in the Secure Enclave, StrongBox or TEE. JS sees `jkt` and `protection`, never the key or a proof.
- mTLS and DPoP **only through `Possessio.fetch`**. The global `fetch`, `XMLHttpRequest`, `<Image>`, `WebSocket` and WebView do not present the certificate and do not sign proofs.
- App Attest (iOS) and Key Attestation (Android), bound to the session (`BK-B8`).
- Passkeys through AuthenticationServices and Credential Manager.

Expo works only with a development build or prebuild. Without the native module every call fails with `nativeModuleMissing`; nothing falls back to `fetch`.

## Native setup (the allowed origins live here)

iOS, in `AppDelegate`:

```swift
import PossessioBridge
PossessioModule.configure(PossessioBridge(configuration: try PossessioBridgeConfiguration(
    allowedOrigins: ["https://api.example.com"],
    sessionKeys: KeychainSessionKeys(service: "com.example.app.dpop"),
    mtlsNamespace: "com.example.app.mtls",
    attestor: AppAttestAttestor())))
```

Android, in `MainApplication.onCreate`:

```kotlin
PossessioModule.bridge = PossessioAndroid.bridge(this, listOf("https://api.example.com"), "com.example.app") { currentActivity() }
```

The app's Gradle needs `mavenLocal()` in `allprojects.repositories` while the bridge is only in the local Maven repository, and `compileSdk` 37 (required by `okhttp-android`). To reach a test server with its own root, use `network_security_config` in the app's **debug** build only, never in the SDK.

## Use

```ts
import { Possessio } from "@possessio/react-native";

const { jkt } = await Possessio.startSession();   // at login: send jkt as dpop_jkt
const res = await Possessio.fetch("https://api.example.com/v1/accounts", { accessToken });
const body = await res.json();
```

## State

The JS layer passes the bridge contract cases (`bun test`). The iOS module ran on the Simulator and on an iPhone; the Android module ran in emulators on API 35 and API 28 (no StrongBox there, so `protection` is `software`). The iOS pod pulls the Swift package through `POSSESSIO_SWIFT_PACKAGE_URL`, and Android uses `possessio-android-bridge` from Maven (local until published).
