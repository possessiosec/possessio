# Inicio rápido: Android (y clientes JVM)

[English](../../getting-started/android.md) · [Português (Brasil)](../../pt-BR/getting-started/android.md) · **Español** · [简体中文](../../zh-Hans/getting-started/android.md)

> Traducción de la versión en inglés. Si difieren, prevalece la [versión en inglés](../../getting-started/android.md).

Requisitos: toolchain JDK 17, Android minSdk 23, OkHttp 5. `possessio-core` no tiene dependencias; `possessio-okhttp` depende de OkHttp; `possessio-android` usa el Android Keystore de la plataforma.

## 1. Agregue las dependencias

```kotlin
dependencies {
    implementation("dev.possessio:possessio-okhttp:0.1.0")   // incluye possessio-core
    implementation("dev.possessio:possessio-android:0.1.0")  // claves en el Android Keystore
}
```

En un cliente JVM común, use solo `possessio-okhttp` con `JcaDPoPSigner` y una clave en software.

> Las coordenadas Maven son provisionales hasta la primera versión; consulte el README del repositorio.

## 2. Solo DPoP

### Cree una clave en el login

```kotlin
import dev.possessio.android.AndroidKeyStoreKeys

val signer = AndroidKeyStoreKeys.createDPoPKey("com.example.app.dpop")   // borra la anterior
telemetry("dpop_key_protection", signer.protection.name)                  // STRONGBOX, TRUSTED_ENVIRONMENT o SOFTWARE
```

Se intenta primero StrongBox y luego el TEE. StrongBox es más lento (de decenas a cientos de milisegundos por firma), y DPoP firma cada solicitud. Mida en dispositivos de gama baja; `createDPoPKey(alias, preferStrongBox = false)` va directo al TEE.

En los arranques siguientes:

```kotlin
val signer = try {
    AndroidKeyStoreKeys.loadDPoPKey("com.example.app.dpop")   // null si no hay sesión
} catch (e: KeyLostException) {
    // Restauración, reinicio de seguridad o fallo del fabricante. Borre los tokens y envíe al login.
    // Nunca reintente en bucle.
    null
}
```

### Arme el cliente

```kotlin
import dev.possessio.okhttp.Possessio

val possessio = Possessio.Builder()
    .dpop(signer)
    .build()

val api: OkHttpClient = possessio.install(OkHttpClient.Builder()).build()
```

`install` agrega dos interceptores y desactiva las redirecciones (la prueba se firma para la URL original). Use este cliente solo para las APIs protegidas y mantenga una instancia por sesión de login: guarda el reloj corregido y los nonces por origen.

### Obtenga un token vinculado a DPoP

Llame al token endpoint sin encabezado `Authorization`. El interceptor de red agrega una prueba sin `ath`.

```kotlin
val tokenRequest = Request.Builder()
    .url("https://auth.example.com/oauth2/token")
    .post(FormBody.Builder()
        .add("grant_type", "authorization_code")
        .add("code", code)
        .add("redirect_uri", redirectUri)
        .add("client_id", clientId)
        .add("code_verifier", verifier)
        .build())
    .build()
api.newCall(tokenRequest).execute().use { /* lea token_type = DPoP */ }
```

Para el `dpop_jkt` de la solicitud de autorización o de PAR, use `signer.publicJwk.thumbprint()`.

### Llame a la API

A diferencia del cliente Swift, la integración con OkHttp no es dueña del token. Escriba usted el encabezado `Authorization`:

```kotlin
val request = Request.Builder()
    .url("https://api.example.com/v1/accounts")
    .header("Authorization", "DPoP $accessToken")   // el ath se calcula a partir de este token
    .build()
api.newCall(request).execute()
```

Con `Authorization: Bearer …` la prueba se sigue enviando, sin `ath`. Use `DPoP` para tokens vinculados a DPoP.

El interceptor de reintento repite una llamada como máximo una vez, ante `use_dpop_nonce` o una corrección de reloj, y nunca con cuerpos one-shot. `invalid_token` vuelve a usted: haga el refresh (single-flight) y llame de nuevo.

### Logout

```kotlin
AndroidKeyStoreKeys.delete("com.example.app.dpop")
// borre los tokens guardados; cree una instancia nueva de Possessio en el próximo login
```

## 3. Agregar mTLS

mTLS necesita una CA de dispositivos y un endpoint de enrolamiento. Vea [Requisitos del servidor](../server-requirements.md#4-servicio-de-enrolamiento).

### Enrolamiento

```kotlin
val generation = UUID.randomUUID().toString()
val alias = "com.example.app.mtls.$generation"

// 1. Clave con el desafío del enrolamiento en el certificado de la Key Attestation.
val challenge: ByteArray = fetchEnrollmentChallenge()           // de su servidor
val keyPair = AndroidKeyStoreKeys.createMtlsKey(alias, challenge)
val attestation: List<ByteArray> = AndroidKeyStoreKeys.attestationChain(alias)

// 2. CSR (PKCS#10), firmado dentro del Keystore.
val csr: ByteArray = Pkcs10.build(keyPair.public as ECPublicKey) { info ->
    Signature.getInstance("SHA256withECDSA").run {
        initSign(keyPair.private); update(info); sign()
    }
}

// 3. Envíe CSR + cadena de atestación (+ token de Play Integrity) por el cliente con DPoP.
val issuedChain: List<X509Certificate> = enroll(csr, attestation)

// 4. Arme la identidad.
val identity = AndroidKeyStoreKeys.mtlsIdentity(alias, issuedChain)
    ?: error("clave de $alias no encontrada")
```

Guarde la cadena emitida en el almacenamiento privado de la app y persista `generation`.

### Use la identidad

```kotlin
val identities = MutableIdentitySource(identity)

val trustManager: X509TrustManager = TrustManagerFactory
    .getInstance(TrustManagerFactory.getDefaultAlgorithm())
    .apply { init(null as KeyStore?) }
    .trustManagers.filterIsInstance<X509TrustManager>().first()

val possessio = Possessio.Builder()
    .dpop(signer)                        // mantenga DPoP activo, u omítalo
    .mtls(identities, trustManager)
    .build()
val api = possessio.install(OkHttpClient.Builder()).build()
```

`trustManager` es el que ya usa para el servidor. El pinning sigue en el `CertificatePinner` de OkHttp.

### Renovación

```kotlin
// cree la siguiente generación como arriba, y luego:
identities.set(newIdentity)
possessio.resetConnections(api)          // descarta conexiones del pool e invalida sesiones TLS en caché
AndroidKeyStoreKeys.delete(previousAlias)
```

Renueve el token justo después de la renovación si lleva `cnf.x5t#S256`, porque está vinculado al certificado antiguo.

### StrongBox y TLS

TLS necesita firmas `DIGEST_NONE` (Conscrypt calcula el hash antes de llamar a la clave). Algunas implementaciones de StrongBox lo rechazan durante el handshake. Pruebe en dispositivos físicos y, si el handshake falla, use `createMtlsKey(alias, challenge, preferStrongBox = false)`.

## 4. Copias de seguridad

Las claves del Keystore nunca entran en copias de seguridad. Sus tokens, la cadena mTLS y la generación guardada tampoco deben entrar: exclúyalos del Auto Backup y de la transferencia entre dispositivos.

```xml
<!-- res/xml/data_extraction_rules.xml (API 31+) -->
<data-extraction-rules>
    <cloud-backup><exclude domain="sharedpref" path="possessio.xml"/></cloud-backup>
    <device-transfer><exclude domain="sharedpref" path="possessio.xml"/></device-transfer>
</data-extraction-rules>
```

Use `android:fullBackupContent` con las mismas exclusiones para las API 23 a 30. Una app restaurada sin sus claves debe caer en el camino de `KeyLostException`, no en un bucle.

## 5. ProGuard y R8

`possessio-android` incluye consumer rules. No hace falta configuración adicional.

## Lista de verificación

- [ ] Clave DPoP nueva en cada login, borrada en el logout.
- [ ] `signer.protection` enviado a la telemetría.
- [ ] `Authorization: DPoP <token>` en las llamadas con tokens vinculados a DPoP.
- [ ] Un `OkHttpClient` dedicado a las APIs protegidas, uno por sesión.
- [ ] Refresh single-flight ante `invalid_token`.
- [ ] `KeyLostException` lleva al login, nunca a un bucle de reintentos.
- [ ] Tokens y cadena mTLS excluidos de las copias de seguridad.
- [ ] (mTLS) Renovación seguida de `resetConnections(client)` y un refresh del token.
- [ ] Probado en dispositivos físicos con y sin StrongBox.

Siguiente: [Referencia de la API (Kotlin)](../api/kotlin.md).
