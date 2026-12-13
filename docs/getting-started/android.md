# Getting started: Android (and JVM clients)

**English** · [Português (Brasil)](../pt-BR/getting-started/android.md) · [Español](../es/getting-started/android.md) · [简体中文](../zh-Hans/getting-started/android.md)

Requirements: JDK 17 toolchain, Android minSdk 23, OkHttp 5. `possessio-core` has no dependencies; `possessio-okhttp` depends on OkHttp; `possessio-android` uses the platform Android Keystore.

## 1. Add the dependencies

```kotlin
dependencies {
    implementation("dev.possessio:possessio-okhttp:0.1.0")   // brings possessio-core
    implementation("dev.possessio:possessio-android:0.1.0")  // Android Keystore keys
}
```

On a plain JVM client, use `possessio-okhttp` alone with `JcaDPoPSigner` and a software key.

> The Maven coordinates are provisional until the first release; check the repository README.

## 2. DPoP only

### Create a key at login

```kotlin
import dev.possessio.android.AndroidKeyStoreKeys

val signer = AndroidKeyStoreKeys.createDPoPKey("com.example.app.dpop")   // deletes the previous one
telemetry("dpop_key_protection", signer.protection.name)                  // STRONGBOX, TRUSTED_ENVIRONMENT or SOFTWARE
```

StrongBox is tried first, then the TEE. StrongBox is slower (tens to hundreds of milliseconds per signature), and DPoP signs every request. Measure on low-end devices; `createDPoPKey(alias, preferStrongBox = false)` goes straight to the TEE.

On later launches:

```kotlin
val signer = try {
    AndroidKeyStoreKeys.loadDPoPKey("com.example.app.dpop")   // null if there is no session
} catch (e: KeyLostException) {
    // Restore, security reset or vendor bug. Delete tokens and send the user to login.
    // Never retry in a loop.
    null
}
```

### Build the client

```kotlin
import dev.possessio.okhttp.Possessio

val possessio = Possessio.Builder()
    .dpop(signer)
    .build()

val api: OkHttpClient = possessio.install(OkHttpClient.Builder()).build()
```

`install` adds two interceptors and turns off redirects (the proof is signed for the original URL). Use this client only for the protected APIs, and keep one instance per login session: it holds the corrected clock and the per-origin nonces.

### Get a DPoP-bound token

Call the token endpoint with no `Authorization` header. The network interceptor adds a proof without `ath`.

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
api.newCall(tokenRequest).execute().use { /* parse token_type = DPoP */ }
```

For `dpop_jkt` in the authorization or PAR request, use `signer.publicJwk.thumbprint()`.

### Call the API

Unlike the Swift client, the OkHttp integration does not own the token. Write the `Authorization` header yourself:

```kotlin
val request = Request.Builder()
    .url("https://api.example.com/v1/accounts")
    .header("Authorization", "DPoP $accessToken")   // ath is computed from this token
    .build()
api.newCall(request).execute()
```

With `Authorization: Bearer …` the proof is still sent, without `ath`. Use `DPoP` for DPoP-bound tokens.

The retry interceptor repeats a call at most once, on `use_dpop_nonce` or a clock correction, and never for one-shot bodies. `invalid_token` is returned to you: refresh (single-flight) and call again.

### Logout

```kotlin
AndroidKeyStoreKeys.delete("com.example.app.dpop")
// delete stored tokens; build a new Possessio instance at the next login
```

## 3. Adding mTLS

mTLS needs a device CA and an enrollment endpoint. See [Server requirements](../server-requirements.md#4-enrollment-service).

### Enroll

```kotlin
val generation = UUID.randomUUID().toString()
val alias = "com.example.app.mtls.$generation"

// 1. Key with the enrollment challenge in the Key Attestation certificate.
val challenge: ByteArray = fetchEnrollmentChallenge()           // from your server
val keyPair = AndroidKeyStoreKeys.createMtlsKey(alias, challenge)
val attestation: List<ByteArray> = AndroidKeyStoreKeys.attestationChain(alias)

// 2. CSR (PKCS#10), signed inside the Keystore.
val csr: ByteArray = Pkcs10.build(keyPair.public as ECPublicKey) { info ->
    Signature.getInstance("SHA256withECDSA").run {
        initSign(keyPair.private); update(info); sign()
    }
}

// 3. Send CSR + attestation chain (+ Play Integrity token) over the DPoP client.
val issuedChain: List<X509Certificate> = enroll(csr, attestation)

// 4. Build the identity.
val identity = AndroidKeyStoreKeys.mtlsIdentity(alias, issuedChain)
    ?: error("key for $alias not found")
```

Store the issued chain in app-private storage and persist `generation`.

### Use the identity

```kotlin
val identities = MutableIdentitySource(identity)

val trustManager: X509TrustManager = TrustManagerFactory
    .getInstance(TrustManagerFactory.getDefaultAlgorithm())
    .apply { init(null as KeyStore?) }
    .trustManagers.filterIsInstance<X509TrustManager>().first()

val possessio = Possessio.Builder()
    .dpop(signer)                        // keep DPoP on, or omit
    .mtls(identities, trustManager)
    .build()
val api = possessio.install(OkHttpClient.Builder()).build()
```

`trustManager` is the one you already use for the server. Pinning stays in OkHttp's `CertificatePinner`.

### Renew

```kotlin
// create the next generation as above, then:
identities.set(newIdentity)
possessio.resetConnections(api)          // evict pooled connections, invalidate cached TLS sessions
AndroidKeyStoreKeys.delete(previousAlias)
```

Refresh the token right after renewal if it carries `cnf.x5t#S256`, because it is bound to the old certificate.

### StrongBox and TLS

TLS needs `DIGEST_NONE` signing (Conscrypt hashes before calling the key). Some StrongBox implementations reject that during the handshake. Test on physical devices and fall back with `createMtlsKey(alias, challenge, preferStrongBox = false)` if the handshake fails.

## 4. Backups

Keystore keys never go into backups. Your tokens, the mTLS chain and the stored generation must not either: exclude them from Auto Backup and device-to-device transfer.

```xml
<!-- res/xml/data_extraction_rules.xml (API 31+) -->
<data-extraction-rules>
    <cloud-backup><exclude domain="sharedpref" path="possessio.xml"/></cloud-backup>
    <device-transfer><exclude domain="sharedpref" path="possessio.xml"/></device-transfer>
</data-extraction-rules>
```

Use `android:fullBackupContent` with the same exclusions for API 23 to 30. A restored app without its keys must fall into the `KeyLostException` path, not loop.

## 5. ProGuard and R8

`possessio-android` ships consumer rules. No extra configuration is needed.

## Checklist

- [ ] New DPoP key at every login, deleted at logout.
- [ ] `signer.protection` sent to telemetry.
- [ ] `Authorization: DPoP <token>` on calls with DPoP-bound tokens.
- [ ] A dedicated `OkHttpClient` for protected APIs, one per session.
- [ ] Single-flight refresh on `invalid_token`.
- [ ] `KeyLostException` leads to login, never to a retry loop.
- [ ] Tokens and the mTLS chain excluded from backup.
- [ ] (mTLS) Renewal followed by `resetConnections(client)` and a token refresh.
- [ ] Tested on physical devices with and without StrongBox.

Next: [API reference (Kotlin)](../api/kotlin.md).
