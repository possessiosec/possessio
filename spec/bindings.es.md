# React Native, Flutter y Web

[English](bindings.md) · [Português (Brasil)](bindings.pt-BR.md) · **Español** · [简体中文](bindings.zh-Hans.md)

> Borrador 0.1.0 · 2026-11-28. Reglas `BK-B1..B29`, amenazas `ST-98..ST-109`, `ST-210..ST-216`. Prevalece el inglés.
> Base: las reglas de [README.es.md](README.es.md) (`BK-K`, `BK-J`, `BK-P`, `BK-C`, `BK-M`), [passkey-and-dbsc.md](passkey-and-dbsc.md) (`BK-W`, `BK-D`), W3C WebCrypto, W3C WebAuthn nivel 3, Apple App Attest, Android Key Attestation, el borrador DBSC del WICG.

React Native y Flutter reciben **capas delgadas sobre los SDK nativos** (Swift y Kotlin). La clave se crea, se guarda y se usa solo en código nativo; JavaScript y Dart ven el resultado de la petición, nunca la clave ni el proof. La Web recibe **su propia implementación en TypeScript** de las reglas del cliente, porque el navegador no tiene un SDK nativo al que llamar.

## 1. Qué garantiza de verdad cada plataforma

Comprobado contra las API de cada plataforma, no supuesto. "Nativo" es el SDK de Swift o Kotlin que corre debajo.

| Función | iOS / Android nativo | React Native | Flutter | Web |
|---|---|---|---|---|
| Clave no exportable en hardware | Sí: Secure Enclave; StrongBox, luego TEE (`KeyProtection`) | **Sí**, la clave nativa; JS solo ve `jkt` y `protection` | **Sí**, igual que React Native | **No.** WebCrypto con `extractable: false` impide que JavaScript lea la clave, pero el navegador la guarda en el perfil, normalmente en software. Se informa como `protection: "browser"`. |
| Certificado de cliente en TLS (mTLS) | Sí (URLSession, OkHttp) | **Solo a través de `Possessio.fetch`**, que ejecuta URLSession/OkHttp en nativo. El `fetch` global, `XMLHttpRequest`, `<Image>`, `WebSocket` y WebView **no** presentan el certificado | **Solo a través de `Possessio.fetch`** (canal de plataforma hasta el cliente nativo). `HttpClient` de `dart:io`, `package:http`, `dio`, `Image.network` y `WebSocket` **no**: `SecurityContext.usePrivateKey` necesita los bytes de la clave privada, que una clave no exportable nunca entrega | **No.** Una página no puede aprovisionar un certificado de cliente con una clave del dispositivo, y el navegador elige certificados del almacén del sistema por su cuenta. La garantía viene de DBSC y DPoP. |
| Proof DPoP | Sí | Sí, nativo, en cada envío, dentro de `Possessio.fetch` | Sí, igual que React Native | **Sí**, en TypeScript con WebCrypto, mismas reglas y vectores |
| Atestación | App Attest; Key Attestation | **Sí**, nativa, ligada a la clave de la sesión (BK-B8) | **Sí**, igual que React Native | **No** hay atestación de app ni de dispositivo en el navegador. La atestación de WebAuthn describe el autenticador, no el dispositivo ni la página, y suele ser `none` en passkeys. |
| Passkey | AuthenticationServices; Credential Manager | **Sí**, llamada nativa, JSON de entrada y de salida | **Sí**, igual que React Native | **Sí**, WebAuthn (`navigator.credentials`) |
| Sesión del navegador atada al dispositivo | n/a | n/a | n/a | **DBSC**, lo hace el propio navegador y termina en el servidor (`BK-D`). Solo donde el navegador trae DBSC; los demás caen en BK-D40. |

Mínimos de plataforma: iOS 16 (el paquete Swift), App Attest iOS 14+, Android minSdk 23 (Key Attestation 24+, StrongBox 28+, passkeys con Credential Manager 28+). React Native con la nueva arquitectura (capa de interop para el módulo Swift). Flutter 3.24+ solo en iOS y Android; Flutter Web y escritorio quedan fuera (Flutter Web heredaría la columna Web). Expo solo funciona con development build o prebuild, nunca en Expo Go.

**Aún no verificado:** el código nativo del puente no se compiló ni se ejecutó en un dispositivo en esta ronda (sin SDK de Android ni Xcode en el entorno de build). App Attest exige un equipo pago de Apple Developer. StrongBox sigue sin probarse en un dispositivo físico. Hasta comprobarlo, las columnas React Native y Flutter son diseño, respaldado por las pruebas del SDK nativo y del puente, no por ejecuciones en dispositivo.

## 2. Capas nativas (React Native y Flutter)

| ID | Regla |
|---|---|
| BK-B1 | Las claves privadas solo existen en código nativo. La API de JS/Dart no tiene ninguna operación que devuelva material de clave, una firma sobre bytes elegidos por quien llama ni un proof DPoP. |
| BK-B2 | Una petición protegida solo pasa por el `fetch` de la capa, que corre en el SDK nativo (`PossessioClient` en iOS, `Possessio` + OkHttp en Android). Todas las reglas `BK-C*` y `BK-M*` se aplican en nativo: proof nuevo por envío, nonce por origen, un reintento, sin redirecciones, pinning, errores de TLS tipados. |
| BK-B3 | Los orígenes permitidos quedan fijos en la configuración nativa de `PossessioBridge` que la app entrega al módulo al arrancar. La capa rechaza peticiones a cualquier otro origen con `originNotAllowed` antes de firmar nada. JS/Dart no pueden añadir orígenes. |
| BK-B4 | Si falta el módulo nativo (Expo Go, enlace fallido, plataforma no soportada), toda llamada falla con `nativeModuleMissing`. La capa nunca recurre a la pila HTTP del framework ni a una clave en JS/Dart. |
| BK-B5 | Lo que vuelve por el puente a JS/Dart: estado, cabeceras y cuerpo de la respuesta, `jkt`, `protection`, `x5t#S256`, fechas del certificado, el CSR, la evidencia de atestación y las respuestas de WebAuthn. Nunca las cabeceras `DPoP` ni `Authorization` de la petición. |
| BK-B6 | Una cabecera `DPoP` puesta por quien llama se descarta; `Authorization` también, y el token va en el campo `accessToken` para que el nativo arme `DPoP <token>` o `Bearer <token>` (BK-C7) y calcule el `ath`. |
| BK-B7 | Los cuerpos cruzan el puente en base64, hasta 8 MiB en cada sentido por defecto. No hay soporte de streams, así que todo cuerpo se puede reenviar y BK-C6 nunca aplica. |
| BK-B8 | La atestación queda ligada a la sesión: `clientDataHash` = SHA-256 de la cadena ASCII `possessio-attest-v1.<challenge>.<jkt>.<spki>`, donde `challenge` es el desafío del servidor en base64url, `jkt` es el thumbprint de la clave DPoP y `spki` es base64url(SHA-256(SPKI)) de la clave mTLS instalada, o `-` si no la hay (vectores `attestBinding`). `attest` lo usa como `clientDataHash` de App Attest en iOS y como desafío de la Key Attestation de una clave nueva solo para atestar en Android. Cuando `createMtlsKey` se llama con desafío en Android, la Key Attestation de la propia clave nueva usa `spki` = `-`, porque la clave aún no existe; su SPKI está en la hoja de la atestación. Una clave del Secure Enclave no tiene atestación propia, así que en iOS la app llama a `attest` después de instalar el certificado. |
| BK-B9 | Passkey: la capa pasa las opciones WebAuthn del servidor (JSON) a la API de la plataforma y devuelve la respuesta de la plataforma (JSON). La app debe publicar los archivos de asociación (`webcredentials` en `apple-app-site-association`, `assetlinks.json`). Una passkey nunca es prueba de dispositivo (BK-W3). |
| BK-B10 | Los errores tienen los mismos códigos en todas las capas: `nativeModuleMissing`, `notConfigured`, `originNotAllowed`, `invalidUrl`, `noSession`, `keyLost`, `pinning` (con `host`), `deviceClockSuspect`, `network`, `bodyTooLarge`, `attestationUnavailable`, `passkeyCancelled`, `passkeyFailed`, `unsupported`. Ningún error lleva token, proof, clave ni cuerpo. |
| BK-B11 | `startSession` crea una clave DPoP nueva (borrando la anterior, BK-K4) y devuelve el `jkt` para `dpop_jkt` (BK-W1). `endSession` borra la clave y los nonces. |
| BK-B12 | Matrícula mTLS por la capa: `createMtlsKey` crea la clave en nativo y devuelve el CSR (BK-M4) y la atestación; `installCertificate` guarda la cadena emitida y reinicia las conexiones (BK-M1). La clave privada nunca sale del Keychain ni del Keystore. |
| BK-B13 | El protocolo del puente (nombres de operaciones, campos, códigos de error) es el mismo en React Native y en Flutter, y se prueba con los casos de [`contract/bridge-cases.json`](contract/bridge-cases.json) en ambos lados. |

### 2.1 Verificación de la atestación en el servidor

El verificador es `go/attest`: App Attest (`apple-appattest`) y Key Attestation (`android-key`), CBOR y DER estrictos, cadena solo hasta las raíces configuradas y en el orden enviado, raíces de Apple y Google fijadas por el SHA-256 del DER. El `clientDataHash` de BK-B8 ata el `jkt` de la sesión y el SPKI del mTLS, y el verificador siempre lo recalcula. La matriculación (`go/enroll`) lo usa mediante `enroll.PlatformAttestation`, que cumple `InstalledKeyAttestationVerifier`. Para Keycloak y los gateways JVM, que lo llaman en proceso, la biblioteca de la integración JVM `possessio-server` trae el mismo verificador (paquete `dev.possessio.server.attest`). El servidor de passkey del gate verifica WebAuthn, que es otro formato.

| ID | Regla |
|---|---|
| BK-B14 | El desafío de atestación tiene 32 bytes aleatorios en base64url, lo emite el servidor para una sesión (`jkt`), se usa una vez y vale como máximo 5 minutos (por defecto 2). El primer intento de verificación lo consume, con éxito o no. Un desafío desconocido, vencido, reutilizado o de otra sesión se rechaza antes de leer la evidencia. |
| BK-B15 | El servidor nunca toma el `clientDataHash` del cliente. Lo recalcula con BK-B8 a partir del desafío que emitió, el `jkt` de la sesión y el SPKI de la clave mTLS que conoce (`-` si no hay) (vectores `attestBinding`). |
| BK-B16 | App Attest (`apple-appattest`) se acepta solo si se cumple todo esto: el objeto de atestación es CBOR estricto (longitudes definidas, sin claves repetidas en mapas, sin bytes sobrantes, como máximo 64 KiB); `fmt` es `apple-appattest`; `x5c` (hoja, luego intermedio) llega a la Apple App Attestation Root CA fijada y cada certificado es válido en el momento de la verificación; la extensión `1.2.840.113635.100.8.2` de la hoja contiene el nonce SHA-256(`authData` ‖ `clientDataHash`); `rpIdHash` es SHA-256(`<teamId>.<bundleId>`) de la configuración; el contador es 0; `aaguid` es `appattest` seguido de siete bytes cero, o `appattestdevelop` solo con el entorno de desarrollo habilitado en la configuración (desactivado por defecto); el id de la credencial es el SHA-256 de la clave pública de la hoja (punto X9.62 sin comprimir) y es igual al `keyId` enviado por la app; la clave COSE de `authData` es la clave de la hoja; el flag AT (0x40) está activo; con el flag ED (0x80) activo, exactamente un mapa CBOR estricto con claves de texto sigue a la clave COSE y cierra `authData` (las versiones actuales de iOS incluyen uno, por ejemplo `apple_bundle_version_01`), y sin ED nada sigue a la clave COSE; las extensiones no deciden nada. El recibo vuelve a quien llama sin verificar. |
| BK-B17 | Android Key Attestation (`android-key`) se acepta solo si: la cadena (hoja primero) verifica firma por firma hasta una de las raíces configuradas y cada certificado es válido en el momento de la verificación; la hoja lleva la extensión `1.3.6.1.4.1.11129.2.1.17`; su `attestationChallenge` es igual al `clientDataHash`; `attestationSecurityLevel` es TrustedEnvironment o StrongBox, salvo que la atestación por software esté habilitada en la configuración (solo emuladores y pruebas, desactivada por defecto). El resultado informa el nivel de seguridad, la clave pública atestada y, si están, `verifiedBootState` y `deviceLocked`. La biblioteca no descarga la lista de revocación; la comprueba el despliegue. |
| BK-B18 | Las raíces vienen solo de la configuración. Un certificado raíz dentro de la evidencia nunca se usa como ancla de confianza. En producción, la raíz de Apple y las raíces de atestación por hardware de Google; la cadena de un emulador termina en otra raíz y se rechaza, salvo que esa raíz se configure a propósito. La biblioteca incluye las raíces oficiales fijadas por el SHA-256 del DER y se niega a cargar una copia distinta: Apple App Attestation Root CA `1cb9823ba28ba6ad2d33a006941de2ae4f513ef1d4e831b9f7e0fa7b6242c932`; raíces de atestación por hardware de Google `cedb1cb6dc896ae5ec797348bce9286753c2b38ee71ce0fbe34a9a1248800dfc` (RSA, serial f92009e853b6b045, 2022–2042) y `6d9db4ce6c5c0b293166d08986e05774a8776ceb525d9e4329520de12ba4bcc0` (Key Attestation CA1, EC P-384, 2025–2035). Se siguen pasando explícitamente en la configuración; no hay valor por defecto implícito. Cambiar la lista es un cambio revisado de la spec y del código. **Pendiente:** el pin de la Apple App Attestation Root CA aún no se confirmó con una fuente independiente (solo con la copia descargada de apple.com/certificateauthority); no lo trate como verificado hasta que esa comprobación quede registrada. |
| BK-B19 | Un rechazo lleva un motivo (`challenge`, `malformed`, `format`, `chain`, `nonce`, `rpId`, `counter`, `environment`, `keyId`, `securityLevel`) y nunca la evidencia. La biblioteca nunca convierte una verificación fallida en aceptación sin atestación; seguir sin atestación es política del servidor. |

## 3. Web (`@possessio/web`)

| ID | Regla |
|---|---|
| BK-B20 | La clave DPoP es ECDSA P-256 de WebCrypto, generada con `extractable: false` y guardada como `CryptoKey` en IndexedDB. Su `protection` es `browser`; el SDK nunca la informa como hardware. |
| BK-B21 | Los proofs siguen BK-J y BK-P al pie de la letra y se prueban contra los mismos vectores (`thumbprints`, `rfc7638`, `htu`, `htuInvalid`, `ath`, `proof`). WebCrypto ya devuelve R ‖ S, así que los vectores `der` no aplican. |
| BK-B22 | El cliente sigue BK-C1 a BK-C7: proof nuevo por envío, nonce por origen, como máximo un reintento, `redirect: "manual"` con DPoP, y un cuerpo que no se puede reenviar (`ReadableStream`) desactiva el reintento. Una API en otro origen debe permitir en CORS las cabeceras de petición `DPoP` y `Authorization` y exponer `DPoP-Nonce`, `WWW-Authenticate` y `Date`; sin eso el navegador las oculta y las reglas de nonce y reloj no funcionan. |
| BK-B23 | No hay mTLS en la Web. Un `jkt` de la Web ata los tokens a la sesión del navegador; nunca se registra como dispositivo (BK-S5). El servidor registra la sesión con nivel de garantía `browser`. |
| BK-B24 | DBSC lo hace el navegador. El SDK no añade nada en la página; el lado del servidor es `possessio-dbsc` y el gate (`BK-D*`). |
| BK-B25 | Una clave por sesión de login: `startSession` reemplaza la clave, `endSession` la borra. Almacenamiento borrado por el usuario o por el navegador (por ejemplo, Safari borrando el almacenamiento de scripts tras días sin interacción) significa clave perdida y nuevo login, nunca una clave nueva silenciosa con los tokens viejos. |
| BK-B26 | El cliente rechaza orígenes fuera de `allowedOrigins`. En el navegador esto protege contra errores y llamadas de "confused deputy", no contra scripts que corren en la página (ST-104). |
| BK-B27 | Los auxiliares de passkey convierten el JSON de opciones WebAuthn del servidor a los tipos del navegador y la respuesta de vuelta a JSON, usando `parseCreationOptionsFromJSON` y `toJSON` cuando el navegador los tiene. |
| BK-B28 | No hay atestación en la Web: el SDK no expone llamada de atestación y el servidor no se la pide al navegador. |
| BK-B29 | Los errores reutilizan los códigos de BK-B10 que aplican (`originNotAllowed`, `invalidUrl`, `noSession`, `keyLost`, `network`, `passkeyCancelled`, `passkeyFailed`, `unsupported`). |

## 4. Amenazas

Mismo formato que [suite/threat-model.md](suite/threat-model.md). TB1 es la frontera del cliente.

| ID | TB | STRIDE | Amenaza | Mitigación | Reglas | P×I | Riesgo |
|---|---|---|---|---|---|---|---|
| ST-98 | TB1 | S, E | Un bundle JS/Dart comprometido (actualización over-the-air, paquete malicioso) usa la capa como oráculo de firma para otro origen | Orígenes fijos en nativo; ninguna llamada de firma cruda ni de exportar proof; el proof se hace dentro del envío nativo | BK-B1, BK-B3 | 3×4 | Alto |
| ST-99 | TB1 | S, E | La app envía una llamada protegida por la pila del framework (`fetch`, `dio`, `Image`) y la petición sale sin mTLS ni DPoP | El servidor la rechaza (BK-S1); la capa no tiene fallback a bearer para orígenes protegidos; la documentación lista las pilas que no sirven | BK-B2, BK-S1 | 4×2 | Medio |
| ST-100 | TB1 | I | Tokens o proofs se filtran por herramientas de depuración de JS/Dart (inspectores de red, logs, informes de fallos) | El proof nunca cruza el puente; las cabeceras de la petición no vuelven; los errores no llevan secretos | BK-B5, BK-B10 | 3×3 | Medio |
| ST-101 | TB1 | S | Se genera evidencia de atestación para una clave distinta de la de sesión y se reutiliza con una clave robada | `clientDataHash` ata desafío, `jkt` y SPKI del mTLS; el servidor lo recalcula | BK-B8 | 2×4 | Medio |
| ST-102 | TB1 | E | La capa recurre en silencio a una clave JS/Dart o a la pila HTTP del framework cuando falta el módulo nativo | Toda llamada falla con `nativeModuleMissing`; no hay implementación de clave en JS/Dart en los paquetes | BK-B4 | 2×4 | Medio |
| ST-103 | TB1 | T | Se añade código que exporta la clave para alimentar el `SecurityContext` de `dart:io` o una biblioteca TLS en JS "para que funcione el mTLS" | No hay API de exportación; una clave en hardware no se exporta de todos modos; un cambio así rompe BK-B1 y se rechaza en revisión | BK-B1 | 2×4 | Medio |
| ST-104 | TB1 | S, E | Web: un script inyectado en la página (XSS, script de terceros comprometido) usa la clave no exportable mientras la página está abierta | CSP y Trusted Types; tokens de vida corta; step-up en operaciones sensibles (BK-W4); residual: una clave no exportable impide copiarla, no usarla en el sitio | BK-B20, BK-B26 | 3×4 | Alto |
| ST-105 | TB1 | S | Web: un malware copia el perfil del navegador, y con él la clave WebCrypto, a otro equipo | El `jkt` de la Web nunca es dispositivo (BK-B23); DBSC mantiene atada la sesión de cookie donde el navegador usa TPM; nivel de garantía `browser` | BK-B23, BK-D9 | 2×4 | Medio |
| ST-106 | TB1 | E | Web: se usa un navegador sin DBSC para mantener viva una sesión de cookie robada | Detección por comportamiento y `unsupported_browser` en `enforce` | BK-D40 | 3×3 | Medio |
| ST-107 | TB1 | T, I | En un dispositivo con root o jailbreak, instrumentación (Frida y similares) intercepta el puente para leer tokens o lanzar peticiones | Mismo riesgo residual que el SDK nativo: la clave queda en hardware, la atestación señala el dispositivo, los tokens son cortos | BK-B8, BK-K2 | 2×3 | Medio |
| ST-108 | TB1 | D | Web: el navegador borra IndexedDB y la app crea en silencio una clave nueva con tokens viejos | Clave perdida significa nuevo login; los tokens atados al `jkt` viejo fallan cerrados | BK-B25 | 3×2 | Medio |
| ST-109 | TB1 | I | Un cuerpo de respuesta grande copiado por el puente agota la memoria en dispositivos de gama baja | Límite por defecto de 8 MiB en cada sentido, error `bodyTooLarge` | BK-B7 | 2×2 | Bajo |
| ST-210 | TB7 | S | Un objeto de atestación capturado en una sesión se reenvía en otra, o dos veces | Desafío de un solo uso atado a la sesión; `clientDataHash` recalculado por el servidor con el `jkt` y el SPKI de la sesión | BK-B14, BK-B15 | 3×4 | Alto |
| ST-211 | TB7 | S | Evidencia producida por otra app (otro team o bundle id) se presenta como nuestra | `rpIdHash` comparado con el id de app configurado | BK-B16 | 2×4 | Medio |
| ST-212 | TB7 | E | Un objeto App Attest del entorno de desarrollo se acepta en producción | `appattestdevelop` rechazado salvo habilitación en la configuración, desactivada por defecto | BK-B16 | 3×3 | Medio |
| ST-213 | TB7 | S | Una cadena falsificada que termina en una raíz propia, o una raíz puesta dentro de `x5c`, pasa la verificación | Raíces fijadas en la configuración; raíces de la evidencia ignoradas | BK-B18 | 2×5 | Alto |
| ST-214 | TB7 | D, T | CBOR o DER manipulado agota el parser o lo leen distinto dos parsers | Decodificador estricto: longitudes definidas, sin claves repetidas, sin bytes sobrantes, límites de tamaño y profundidad | BK-B16 | 2×3 | Medio |
| ST-215 | TB7 | S | Una Key Attestation de emulador o solo de software se acepta como hardware | Nivel de seguridad comprobado; software solo por configuración; las raíces de emulador no son las de Google | BK-B17, BK-B18 | 3×4 | Alto |
| ST-216 | TB7 | S | La clave de atestación filtrada de un modelo de dispositivo (revocada por Google) sigue firmando cadenas de aspecto válido | El despliegue comprueba la lista de revocación de Google; la biblioteca documenta que no lo hace | BK-B17 | 2×4 | Medio (residual) |

## 5. Pruebas

- React Native y Flutter: los núcleos nativos del puente (`kotlin/bridge`, `swift/Sources/PossessioBridge`) se prueban contra `spec/vectors` (thumbprint, `htu`, `htuInvalid`, `ath`, `attestBinding`), y los proofs del núcleo Kotlin pasan por el validador de la integración JVM. Las capas JS y Dart se prueban contra `contract/bridge-cases.json`, generado por `bun tools/contract/bridge.ts`.
- Web: `web/` se prueba directamente contra `spec/vectors` (`bun test`), y `bun run test:browser` comprueba en un Chromium real que la clave de IndexedDB sobrevive a una recarga, no se puede exportar y firma proofs que verifican.
- Atestación en el servidor: `go/attest` y la biblioteca de la integración JVM se prueban contra `spec/vectors/attestation.json`, generado por `bun tools/vectors/generate.ts` con OpenSSL: una cadena App Attest sintética y una cadena Key Attestation sintética bajo raíces de prueba, que las pruebas inyectan en lugar de las raíces de Apple y Google, más un caso negativo por comprobación. Los objetos reales de dispositivo y de emulador se comprueban localmente y nunca se suben al repositorio.

## 6. Criterios de aceptación

1. Ninguna API pública de JS, Dart o Web devuelve una clave privada, una firma cruda ni un proof DPoP (BK-B1).
2. Una petición de la capa a un origen no configurado en nativo se rechaza antes de firmar (BK-B3).
3. Sin el módulo nativo, toda llamada falla y no sale ninguna petición (BK-B4).
4. El proof hecho por el puente valida en el validador de la integración JVM, con el `jkt` de los vectores (BK-B2).
5. `clientDataHash` coincide con los vectores `attestBinding` en todas las plataformas (BK-B8).
6. El SDK Web pasa los vectores `thumbprints`, `rfc7638`, `htu`, `htuInvalid` y `ath`, y su clave no se puede exportar (BK-B20, BK-B21).
7. Con DPoP activo, el cliente Web nunca sigue una redirección y reintenta como máximo una vez (BK-B22).
8. El servidor rechaza evidencia de atestación cuyo desafío sea desconocido, vencido, reutilizado o de otra sesión, y recalcula él mismo el `clientDataHash` (BK-B14, BK-B15).
9. Cada caso negativo de `attestation.json` se rechaza con su motivo esperado, y los casos válidos de App Attest y Key Attestation pasan solo con sus raíces configuradas (BK-B16 a BK-B19).
