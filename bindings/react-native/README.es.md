# @possessio/react-native

[English](README.md) · [Português (Brasil)](README.pt-BR.md) · **Español** · [简体中文](README.zh-Hans.md)

Capa delgada sobre los SDK nativos de Possessio. La clave se crea y se usa en Swift o Kotlin; JavaScript solo envía la petición y lee la respuesta. Reglas: [`spec/bindings.es.md` §2](../../spec/bindings.es.md) (`BK-B1..B13`).

## Qué garantiza

- Clave no exportable en el Secure Enclave, StrongBox o TEE. JS ve `jkt` y `protection`, nunca la clave ni un proof.
- mTLS y DPoP **solo a través de `Possessio.fetch`**. El `fetch` global, `XMLHttpRequest`, `<Image>`, `WebSocket` y WebView no presentan el certificado ni firman proofs.
- App Attest (iOS) y Key Attestation (Android), ligados a la sesión (`BK-B8`).
- Passkeys con AuthenticationServices y Credential Manager.

Expo solo funciona con development build o prebuild. Sin el módulo nativo, toda llamada falla con `nativeModuleMissing`; nada recurre a `fetch`.

## Configuración nativa (los orígenes permitidos viven aquí)

iOS, en `AppDelegate`:

```swift
import PossessioBridge
PossessioModule.configure(PossessioBridge(configuration: try PossessioBridgeConfiguration(
    allowedOrigins: ["https://api.example.com"],
    sessionKeys: KeychainSessionKeys(service: "com.example.app.dpop"),
    mtlsNamespace: "com.example.app.mtls",
    attestor: AppAttestAttestor())))
```

Android, en `MainApplication.onCreate`:

```kotlin
PossessioModule.bridge = PossessioAndroid.bridge(this, listOf("https://api.example.com"), "com.example.app") { currentActivity() }
```

El Gradle de la app necesita `mavenLocal()` en `allprojects.repositories` mientras el puente esté solo en el Maven local, y `compileSdk` 37 (lo exige `okhttp-android`). Para hablar con un servidor de prueba con raíz propia, use `network_security_config` solo en el build **debug** de la app, nunca en el SDK.

## Uso

```ts
import { Possessio } from "@possessio/react-native";

const { jkt } = await Possessio.startSession();   // en el login: envíe jkt como dpop_jkt
const res = await Possessio.fetch("https://api.example.com/v1/accounts", { accessToken });
const body = await res.json();
```

## Estado

La capa JS pasa los casos de contrato del puente (`bun test`). El módulo iOS se ejecutó en el Simulador y en un iPhone; el de Android, en emuladores API 35 y API 28 (sin StrongBox, así que `protection` es `software`). El pod de iOS trae el paquete Swift con `POSSESSIO_SWIFT_PACKAGE_URL`, y Android usa `possessio-android-bridge` de Maven (local hasta publicarlo).
