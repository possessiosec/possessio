# Início rápido: Android (e clientes JVM)

[English](../../getting-started/android.md) · **Português (Brasil)** · [Español](../../es/getting-started/android.md) · [简体中文](../../zh-Hans/getting-started/android.md)

Requisitos: toolchain JDK 17, Android minSdk 23, OkHttp 5. O `possessio-core` não tem dependências; o `possessio-okhttp` depende do OkHttp; o `possessio-android` usa o Android Keystore da plataforma.

## 1. Adicione as dependências

```kotlin
dependencies {
    implementation("dev.possessio:possessio-okhttp:0.1.0")   // traz o possessio-core
    implementation("dev.possessio:possessio-android:0.1.0")  // chaves no Android Keystore
}
```

Num cliente JVM comum, use só o `possessio-okhttp` com `JcaDPoPSigner` e uma chave em software.

> As coordenadas Maven são provisórias até o primeiro release; confira o README do repositório.

## 2. Só DPoP

### Crie uma chave no login

```kotlin
import dev.possessio.android.AndroidKeyStoreKeys

val signer = AndroidKeyStoreKeys.createDPoPKey("com.example.app.dpop")   // apaga a anterior
telemetry("dpop_key_protection", signer.protection.name)                  // STRONGBOX, TRUSTED_ENVIRONMENT ou SOFTWARE
```

O StrongBox é tentado primeiro, depois o TEE. O StrongBox é mais lento (de dezenas a centenas de milissegundos por assinatura), e o DPoP assina toda requisição. Meça em aparelhos de entrada; `createDPoPKey(alias, preferStrongBox = false)` vai direto para o TEE.

Nos launches seguintes:

```kotlin
val signer = try {
    AndroidKeyStoreKeys.loadDPoPKey("com.example.app.dpop")   // null se não há sessão
} catch (e: KeyLostException) {
    // Restauração, reset de segurança ou bug de fabricante. Apague os tokens e mande para o login.
    // Nunca repita em loop.
    null
}
```

### Monte o cliente

```kotlin
import dev.possessio.okhttp.Possessio

val possessio = Possessio.Builder()
    .dpop(signer)
    .build()

val api: OkHttpClient = possessio.install(OkHttpClient.Builder()).build()
```

`install` acrescenta dois interceptors e desliga os redirects (o proof foi assinado para a URL original). Use esse cliente só para as APIs protegidas e mantenha uma instância por sessão de login: ela guarda o relógio corrigido e os nonces por origem.

### Obtenha um token vinculado ao DPoP

Chame o token endpoint sem cabeçalho `Authorization`. O interceptor de rede acrescenta um proof sem `ath`.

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
api.newCall(tokenRequest).execute().use { /* leia token_type = DPoP */ }
```

Para o `dpop_jkt` da requisição de autorização ou de PAR, use `signer.publicJwk.thumbprint()`.

### Chame a API

Ao contrário do cliente Swift, a integração com o OkHttp não é dona do token. Escreva o cabeçalho `Authorization` você mesmo:

```kotlin
val request = Request.Builder()
    .url("https://api.example.com/v1/accounts")
    .header("Authorization", "DPoP $accessToken")   // o ath sai deste token
    .build()
api.newCall(request).execute()
```

Com `Authorization: Bearer …` o proof continua indo, sem `ath`. Use `DPoP` para tokens vinculados ao DPoP.

O interceptor de repetição repete uma chamada no máximo uma vez, em `use_dpop_nonce` ou na correção de relógio, e nunca com corpo one-shot. O `invalid_token` volta para você: faça o refresh (single-flight) e chame de novo.

### Logout

```kotlin
AndroidKeyStoreKeys.delete("com.example.app.dpop")
// apague os tokens guardados; monte uma instância nova de Possessio no próximo login
```

## 3. Acrescentando mTLS

O mTLS precisa de uma CA de dispositivos e de um endpoint de matrícula. Veja [Requisitos de servidor](../server-requirements.md#4-serviço-de-matrícula).

### Matrícula

```kotlin
val generation = UUID.randomUUID().toString()
val alias = "com.example.app.mtls.$generation"

// 1. Chave com o desafio da matrícula no certificado da Key Attestation.
val challenge: ByteArray = fetchEnrollmentChallenge()           // vem do seu servidor
val keyPair = AndroidKeyStoreKeys.createMtlsKey(alias, challenge)
val attestation: List<ByteArray> = AndroidKeyStoreKeys.attestationChain(alias)

// 2. CSR (PKCS#10), assinado dentro do Keystore.
val csr: ByteArray = Pkcs10.build(keyPair.public as ECPublicKey) { info ->
    Signature.getInstance("SHA256withECDSA").run {
        initSign(keyPair.private); update(info); sign()
    }
}

// 3. Mande CSR + cadeia de atestação (+ token do Play Integrity) pelo cliente com DPoP.
val issuedChain: List<X509Certificate> = enroll(csr, attestation)

// 4. Monte a identidade.
val identity = AndroidKeyStoreKeys.mtlsIdentity(alias, issuedChain)
    ?: error("chave de $alias não encontrada")
```

Guarde a cadeia emitida no armazenamento privado do app e persista `generation`.

### Use a identidade

```kotlin
val identities = MutableIdentitySource(identity)

val trustManager: X509TrustManager = TrustManagerFactory
    .getInstance(TrustManagerFactory.getDefaultAlgorithm())
    .apply { init(null as KeyStore?) }
    .trustManagers.filterIsInstance<X509TrustManager>().first()

val possessio = Possessio.Builder()
    .dpop(signer)                        // mantenha o DPoP ligado, ou omita
    .mtls(identities, trustManager)
    .build()
val api = possessio.install(OkHttpClient.Builder()).build()
```

O `trustManager` é o mesmo que você já usa para o servidor. O pinning continua no `CertificatePinner` do OkHttp.

### Renovação

```kotlin
// crie a próxima geração como acima, e então:
identities.set(newIdentity)
possessio.resetConnections(api)          // descarta conexões do pool e invalida sessões TLS em cache
AndroidKeyStoreKeys.delete(previousAlias)
```

Renove o token logo depois da renovação se ele trouxer `cnf.x5t#S256`, porque ele está vinculado ao certificado antigo.

### StrongBox e TLS

O TLS precisa de assinatura `DIGEST_NONE` (o Conscrypt calcula o hash antes de chamar a chave). Alguns StrongBox recusam isso durante o handshake. Teste em aparelhos físicos e, se o handshake falhar, use `createMtlsKey(alias, challenge, preferStrongBox = false)`.

## 4. Backups

As chaves do Keystore nunca entram em backup. Os seus tokens, a cadeia mTLS e a geração guardada também não podem entrar: exclua do Auto Backup e da transferência entre aparelhos.

```xml
<!-- res/xml/data_extraction_rules.xml (API 31+) -->
<data-extraction-rules>
    <cloud-backup><exclude domain="sharedpref" path="possessio.xml"/></cloud-backup>
    <device-transfer><exclude domain="sharedpref" path="possessio.xml"/></device-transfer>
</data-extraction-rules>
```

Use `android:fullBackupContent` com as mesmas exclusões da API 23 à 30. Um app restaurado sem as chaves precisa cair no caminho do `KeyLostException`, não num loop.

## 5. ProGuard e R8

O `possessio-android` traz consumer rules. Não é preciso configurar nada.

## Checklist

- [ ] Chave DPoP nova em cada login, apagada no logout.
- [ ] `signer.protection` enviado para a telemetria.
- [ ] `Authorization: DPoP <token>` nas chamadas com tokens vinculados ao DPoP.
- [ ] Um `OkHttpClient` dedicado às APIs protegidas, um por sessão.
- [ ] Refresh single-flight em `invalid_token`.
- [ ] `KeyLostException` leva ao login, nunca a um loop de repetição.
- [ ] Tokens e cadeia mTLS fora do backup.
- [ ] (mTLS) Renovação seguida de `resetConnections(client)` e de um refresh do token.
- [ ] Testado em aparelhos físicos com e sem StrongBox.

Próximo: [Referência da API (Kotlin)](../api/kotlin.md).
