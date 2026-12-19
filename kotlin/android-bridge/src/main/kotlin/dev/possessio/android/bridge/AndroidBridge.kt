// Copyright 2026 Under Protection
// SPDX-License-Identifier: Apache-2.0
package dev.possessio.android.bridge

import android.app.Activity
import android.content.Context
import android.os.Build
import android.os.CancellationSignal
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import androidx.credentials.CreateCredentialResponse
import androidx.credentials.CreatePublicKeyCredentialRequest
import androidx.credentials.CreatePublicKeyCredentialResponse
import androidx.credentials.CredentialManager
import androidx.credentials.CredentialManagerCallback
import androidx.credentials.GetCredentialRequest
import androidx.credentials.GetCredentialResponse
import androidx.credentials.GetPublicKeyCredentialOption
import androidx.credentials.PublicKeyCredential
import androidx.credentials.exceptions.CreateCredentialCancellationException
import androidx.credentials.exceptions.CreateCredentialException
import androidx.credentials.exceptions.GetCredentialCancellationException
import androidx.credentials.exceptions.GetCredentialException
import dev.possessio.ClientIdentity
import dev.possessio.DPoPSigner
import dev.possessio.EcCurve
import dev.possessio.android.AndroidKeyStoreKeys
import dev.possessio.android.KeyLostException
import dev.possessio.bridge.Attestation
import dev.possessio.bridge.Attestor
import dev.possessio.bridge.BridgeErrors
import dev.possessio.bridge.BridgeException
import dev.possessio.bridge.CreatedMtlsKey
import dev.possessio.bridge.MtlsKeys
import dev.possessio.bridge.Passkeys
import dev.possessio.bridge.PossessioBridge
import dev.possessio.bridge.PossessioBridgeConfig
import dev.possessio.bridge.SessionKeys
import dev.possessio.okhttp.PinSet
import java.io.File
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.Signature
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicReference

/** Chave DPoP da sessão no Keystore: P-384 no TEE por padrão (S-0064); P-256 por escolha, no StrongBox se pedido. */
public class AndroidSessionKeys(
    private val alias: String,
    private val preferStrongBox: Boolean = false,
    private val curve: EcCurve = EcCurve.P384,
) : SessionKeys {
    override fun create(): DPoPSigner = AndroidKeyStoreKeys.createDPoPKey(alias, preferStrongBox, curve)

    override fun load(): DPoPSigner? = try {
        AndroidKeyStoreKeys.loadDPoPKey(alias)
    } catch (e: KeyLostException) {
        throw BridgeException(BridgeErrors.KEY_LOST)
    }

    override fun delete(): Unit = AndroidKeyStoreKeys.delete(alias)
}

/**
 * Chave e cadeia do mTLS. A chave fica no Keystore; a cadeia (pública) fica em `noBackupFilesDir`,
 * fora do Auto Backup, como pede o `possessio-android`.
 */
public class AndroidMtlsKeys(context: Context, private val namespace: String, private val preferStrongBox: Boolean = true) : MtlsKeys {
    private val dir = File(context.noBackupFilesDir, "possessio-mtls").apply { mkdirs() }
    private fun alias(generation: String) = "$namespace.mtls.$generation"
    private fun chainFile(generation: String) = File(dir, "$generation.chain")

    override fun create(generation: String, attestationChallenge: ByteArray?): CreatedMtlsKey {
        val kp = AndroidKeyStoreKeys.createMtlsKey(alias(generation), attestationChallenge, preferStrongBox)
        val signer: (ByteArray) -> ByteArray = { tbs ->
            Signature.getInstance("SHA256withECDSA").run { initSign(kp.private); update(tbs); sign() }
        }
        return CreatedMtlsKey(
            kp.public as ECPublicKey,
            AndroidKeyStoreKeys.protectionOf(kp.private),
            if (attestationChallenge != null) AndroidKeyStoreKeys.attestationChain(alias(generation)) else emptyList(),
            signer,
        )
    }

    override fun install(generation: String, chain: List<X509Certificate>): ClientIdentity {
        val id = AndroidKeyStoreKeys.mtlsIdentity(alias(generation), chain) ?: throw BridgeException(BridgeErrors.KEY_LOST)
        chainFile(generation).outputStream().use { out -> chain.forEach { c -> out.write(c.encoded) } }
        dir.resolve("current").writeText(generation)
        return id
    }

    override fun delete(generation: String) {
        AndroidKeyStoreKeys.delete(alias(generation))
        chainFile(generation).delete()
        if (dir.resolve("current").takeIf { it.exists() }?.readText() == generation) dir.resolve("current").delete()
    }

    /** Identidade instalada da última vez, para `PossessioBridgeConfig.initialIdentity`. */
    public fun restore(): ClientIdentity? {
        val generation = dir.resolve("current").takeIf { it.exists() }?.readText() ?: return null
        val bytes = chainFile(generation).takeIf { it.exists() }?.readBytes() ?: return null
        val chain = CertificateFactory.getInstance("X.509").generateCertificates(bytes.inputStream()).map { it as X509Certificate }
        return try {
            AndroidKeyStoreKeys.mtlsIdentity(alias(generation), chain)
        } catch (e: KeyLostException) {
            null
        }
    }
}

/**
 * Key Attestation de uma chave só para isso, com o `clientDataHash` de BK-B8 como desafio.
 * A cadeia mostra ao servidor o pacote, a assinatura do app e o estado de boot do aparelho.
 */
public class AndroidKeyAttestor(private val namespace: String) : Attestor {
    override fun attest(clientDataHash: ByteArray): Attestation {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.N) throw BridgeException(BridgeErrors.ATTESTATION_UNAVAILABLE)
        val alias = "$namespace.attest"
        AndroidKeyStoreKeys.delete(alias)
        try {
            val spec = KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_SIGN)
                .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
                .setDigests(KeyProperties.DIGEST_SHA256)
                .setAttestationChallenge(clientDataHash)
                .build()
            KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, "AndroidKeyStore").apply { initialize(spec) }.generateKeyPair()
            val chain = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }.getCertificateChain(alias)
                ?: throw BridgeException(BridgeErrors.ATTESTATION_UNAVAILABLE)
            return Attestation("android-key", chain.map { it.encoded })
        } catch (e: BridgeException) {
            throw e
        } catch (e: Exception) {
            throw BridgeException(BridgeErrors.ATTESTATION_UNAVAILABLE)
        } finally {
            AndroidKeyStoreKeys.delete(alias)
        }
    }
}

/**
 * Passkey pelo Credential Manager (Android 9+ com Google Play services). Bloqueia a thread que chama:
 * chame fora da main thread (os módulos de RN e Flutter já fazem isso).
 */
public class CredentialManagerPasskeys(private val activity: () -> Activity?) : Passkeys {
    private val executor = Executors.newSingleThreadExecutor()

    override fun register(optionsJson: String): String {
        requireJsonObject(optionsJson)
        val a = activity() ?: throw BridgeException(BridgeErrors.PASSKEY_FAILED, "no activity")
        val result = AtomicReference<Result<CreateCredentialResponse>>()
        val done = CountDownLatch(1)
        CredentialManager.create(a).createCredentialAsync(a, CreatePublicKeyCredentialRequest(optionsJson), CancellationSignal(), executor,
            object : CredentialManagerCallback<CreateCredentialResponse, CreateCredentialException> {
                override fun onResult(r: CreateCredentialResponse) { result.set(Result.success(r)); done.countDown() }
                override fun onError(e: CreateCredentialException) { result.set(Result.failure(e)); done.countDown() }
            })
        await(done)
        val r = result.get().getOrElse { e ->
            // A causa fica no nativo para diagnóstico; ao JS/Dart vai só o código (BK-B10).
            throw BridgeException(if (e is CreateCredentialCancellationException) BridgeErrors.PASSKEY_CANCELLED else BridgeErrors.PASSKEY_FAILED, cause = e)
        }
        return (r as? CreatePublicKeyCredentialResponse)?.registrationResponseJson ?: throw BridgeException(BridgeErrors.PASSKEY_FAILED)
    }

    override fun authenticate(optionsJson: String): String {
        requireJsonObject(optionsJson)
        val a = activity() ?: throw BridgeException(BridgeErrors.PASSKEY_FAILED, "no activity")
        val result = AtomicReference<Result<GetCredentialResponse>>()
        val done = CountDownLatch(1)
        val request = GetCredentialRequest(listOf(GetPublicKeyCredentialOption(optionsJson)))
        CredentialManager.create(a).getCredentialAsync(a, request, CancellationSignal(), executor,
            object : CredentialManagerCallback<GetCredentialResponse, GetCredentialException> {
                override fun onResult(r: GetCredentialResponse) { result.set(Result.success(r)); done.countDown() }
                override fun onError(e: GetCredentialException) { result.set(Result.failure(e)); done.countDown() }
            })
        await(done)
        val r = result.get().getOrElse { e ->
            throw BridgeException(if (e is GetCredentialCancellationException) BridgeErrors.PASSKEY_CANCELLED else BridgeErrors.PASSKEY_FAILED, cause = e)
        }
        return (r.credential as? PublicKeyCredential)?.authenticationResponseJson ?: throw BridgeException(BridgeErrors.PASSKEY_FAILED)
    }

    /** O Credential Manager lança IllegalArgumentException para JSON inválido; aqui vira passkeyFailed. */
    private fun requireJsonObject(json: String) {
        val ok = try { org.json.JSONTokener(json).nextValue() is org.json.JSONObject } catch (e: org.json.JSONException) { false }
        if (!ok) throw BridgeException(BridgeErrors.PASSKEY_FAILED, "options are not a JSON object")
    }

    private fun await(done: CountDownLatch) {
        if (!done.await(5, TimeUnit.MINUTES)) throw BridgeException(BridgeErrors.PASSKEY_CANCELLED)
    }
}

/**
 * Monta a ponte do Android com as peças padrão. Chame em `Application.onCreate` e entregue ao
 * módulo de React Native ou Flutter; as origens ficam fixas aqui (BK-B3).
 *
 * ```
 * PossessioReactNative.bridge = PossessioAndroid.bridge(this, listOf("https://api.example.com"), "com.example.app") { currentActivity }
 * ```
 */
public object PossessioAndroid {
    public fun bridge(
        context: Context,
        allowedOrigins: List<String>,
        namespace: String,
        pins: PinSet? = null,
        mtls: Boolean = true,
        preferStrongBoxForDPoP: Boolean = false,
        activity: () -> Activity?,
    ): PossessioBridge {
        val mtlsKeys = if (mtls) AndroidMtlsKeys(context.applicationContext, namespace) else null
        return PossessioBridge(
            PossessioBridgeConfig(
                allowedOrigins = allowedOrigins,
                sessionKeys = AndroidSessionKeys("$namespace.dpop", preferStrongBoxForDPoP),
                mtlsKeys = mtlsKeys,
                pins = pins,
                attestor = AndroidKeyAttestor(namespace),
                passkeys = CredentialManagerPasskeys(activity),
                initialIdentity = mtlsKeys?.restore(),
            ),
        )
    }
}
