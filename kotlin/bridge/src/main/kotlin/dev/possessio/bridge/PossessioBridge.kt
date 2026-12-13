// Copyright 2026 Under Protection
// SPDX-License-Identifier: Apache-2.0
package dev.possessio.bridge

import dev.possessio.Base64Url
import dev.possessio.ClientIdentity
import dev.possessio.CertificateThumbprint
import dev.possessio.DPoP
import dev.possessio.DPoPSigner
import dev.possessio.DeviceClockException
import dev.possessio.KeyProtection
import dev.possessio.MutableIdentitySource
import dev.possessio.NonceStore
import dev.possessio.PinningFailureException
import dev.possessio.Pkcs10
import dev.possessio.ServerClock
import dev.possessio.okhttp.PinSet
import dev.possessio.okhttp.Possessio
import okhttp3.Headers
import okhttp3.MediaType.Companion.toMediaTypeOrNull
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import java.io.IOException
import java.net.URI
import java.security.MessageDigest
import java.security.cert.X509Certificate
import java.security.interfaces.ECPublicKey
import java.util.Base64
import javax.net.ssl.TrustManagerFactory
import javax.net.ssl.X509TrustManager

/** Códigos de erro iguais em todas as camadas (BK-B10). */
public object BridgeErrors {
    public const val NATIVE_MODULE_MISSING: String = "nativeModuleMissing"
    public const val NOT_CONFIGURED: String = "notConfigured"
    public const val ORIGIN_NOT_ALLOWED: String = "originNotAllowed"
    public const val INVALID_URL: String = "invalidUrl"
    public const val NO_SESSION: String = "noSession"
    public const val KEY_LOST: String = "keyLost"
    public const val PINNING: String = "pinning"
    public const val DEVICE_CLOCK_SUSPECT: String = "deviceClockSuspect"
    public const val NETWORK: String = "network"
    public const val BODY_TOO_LARGE: String = "bodyTooLarge"
    public const val ATTESTATION_UNAVAILABLE: String = "attestationUnavailable"
    public const val PASSKEY_CANCELLED: String = "passkeyCancelled"
    public const val PASSKEY_FAILED: String = "passkeyFailed"
    public const val UNSUPPORTED: String = "unsupported"
}

/** Erro da ponte. A mensagem nunca carrega token, proof, chave ou corpo. */
public class BridgeException(public val code: String, message: String = code, public val host: String? = null, cause: Throwable? = null) :
    Exception(message, cause)

public class BridgeRequest(
    public val method: String,
    public val url: String,
    public val headers: List<Pair<String, String>>,
    public val body: ByteArray?,
    public val accessToken: String?,
)

public class BridgeResponse(public val status: Int, public val headers: List<Pair<String, String>>, public val body: ByteArray)

public class SessionInfo(public val jkt: String, public val protection: String)

/** Chave DPoP da sessão. No Android, o Keystore (`AndroidBridgeKeys`); em testes, software. */
public interface SessionKeys {
    /** Apaga a chave anterior e cria outra (BK-K4). */
    public fun create(): DPoPSigner
    /** Chave atual ou `null`. Lança [BridgeException] `keyLost` se a entrada existe e não abre. */
    public fun load(): DPoPSigner?
    public fun delete()
}

/** Chave criada para o mTLS: a pública, quem assina o CSR, onde ficou e a cadeia da Key Attestation. */
public class CreatedMtlsKey(
    public val publicKey: ECPublicKey,
    public val protection: KeyProtection,
    public val attestationChain: List<ByteArray>,
    /** Assina o CertificationRequestInfo e devolve DER (`SHA256withECDSA`). */
    public val signCsr: (ByteArray) -> ByteArray,
)

public interface MtlsKeys {
    public fun create(generation: String, attestationChallenge: ByteArray?): CreatedMtlsKey
    /** Grava a cadeia emitida e devolve a identidade da geração (chave do Keystore + cadeia). */
    public fun install(generation: String, chain: List<X509Certificate>): ClientIdentity
    public fun delete(generation: String)
}

public class Attestation(public val format: String, public val evidence: List<ByteArray>, public val keyId: String? = null)

/** App Attest ou Key Attestation de uma chave só para isso; recebe o `clientDataHash` de BK-B8. */
public fun interface Attestor {
    public fun attest(clientDataHash: ByteArray): Attestation
}

/** WebAuthn da plataforma: JSON do servidor entra, JSON da plataforma sai (BK-B9). */
public interface Passkeys {
    public fun register(optionsJson: String): String
    public fun authenticate(optionsJson: String): String
}

/**
 * Configuração fixada no código nativo do app ao iniciar (BK-B3). O JS/Dart nunca muda isto.
 * @param trustManager validação do servidor; padrão, a do sistema.
 */
public class PossessioBridgeConfig(
    allowedOrigins: List<String>,
    public val sessionKeys: SessionKeys,
    public val mtlsKeys: MtlsKeys? = null,
    public val trustManager: X509TrustManager? = null,
    public val pins: PinSet? = null,
    public val attestor: Attestor? = null,
    public val passkeys: Passkeys? = null,
    public val maxBodyBytes: Int = 8 * 1024 * 1024,
    public val skewRetryThresholdSeconds: Long = 5,
    public val baseClient: OkHttpClient = OkHttpClient(),
    /** Identidade mTLS já instalada, restaurada ao abrir o app. */
    public val initialIdentity: ClientIdentity? = null,
) {
    public val allowedOrigins: Set<String> = allowedOrigins.map { o ->
        val c = PossessioBridge.originOf(o)
        require(c == o.trimEnd('/').lowercase()) { "allowedOrigins precisa de origens canônicas" }
        c
    }.toSet()
}

/**
 * Núcleo da ponte (spec/bindings.md §2). Os módulos de React Native e Flutter só convertem tipos
 * e chamam isto. A chave e o proof nunca saem daqui (BK-B1).
 */
public class PossessioBridge(public val config: PossessioBridgeConfig) {
    private val clock = ServerClock()
    private val nonces = NonceStore()
    private val identity = MutableIdentitySource(config.initialIdentity)
    private val trustManager: X509TrustManager = config.trustManager ?: systemTrustManager()

    private class Active(val signer: DPoPSigner, val possessio: Possessio, val client: OkHttpClient)

    @Volatile private var active: Active? = null

    public fun startSession(): SessionInfo {
        endSession()
        val signer = config.sessionKeys.create()
        val a = build(signer)
        active = a
        return info(signer)
    }

    public fun endSession() {
        // A chave sai primeiro: falha ao fechar conexões não pode deixar a sessão viva (BK-B11).
        val previous = active
        active = null
        nonces.clear()
        config.sessionKeys.delete()
        previous?.let { runCatching { it.possessio.resetConnections(it.client) } }
    }

    /** Sessão atual sem criar chave. */
    public fun session(): SessionInfo? = current()?.signer?.let(::info)

    public fun mtlsIdentity(): ClientIdentity? = identity.current()

    public fun fetch(request: BridgeRequest): BridgeResponse {
        val url = request.url
        try {
            DPoP.htu(url)
        } catch (e: Exception) {
            throw BridgeException(BridgeErrors.INVALID_URL)
        }
        val origin = originOf(url)
        if (origin !in config.allowedOrigins) throw BridgeException(BridgeErrors.ORIGIN_NOT_ALLOWED)
        val body = request.body
        if (body != null && body.size > config.maxBodyBytes) throw BridgeException(BridgeErrors.BODY_TOO_LARGE)
        val a = current() ?: throw BridgeException(BridgeErrors.NO_SESSION)

        val headers = Headers.Builder()
        var contentType: String? = null
        for ((name, value) in request.headers) {
            when (name.lowercase()) {
                "dpop", "authorization" -> Unit // BK-B6
                "content-type" -> contentType = value
                else -> headers.add(name, value)
            }
        }
        request.accessToken?.let { headers.add("Authorization", "DPoP $it") }
        val method = request.method.uppercase()
        val requestBody = body?.toRequestBody(contentType?.toMediaTypeOrNull())
            ?: if (method in METHODS_WITH_BODY) ByteArray(0).toRequestBody(contentType?.toMediaTypeOrNull()) else null
        contentType?.let { if (requestBody == null) headers.add("Content-Type", it) }
        val call = Request.Builder().url(url).headers(headers.build()).method(method, requestBody).build()

        try {
            a.client.newCall(call).execute().use { r ->
                val source = r.body.source()
                if (source.request(config.maxBodyBytes.toLong() + 1)) throw BridgeException(BridgeErrors.BODY_TOO_LARGE)
                val bytes = source.readByteArray()
                return BridgeResponse(r.code, r.headers.map { (n, v) -> n.lowercase() to v }, bytes)
            }
        } catch (e: BridgeException) {
            throw e
        } catch (e: PinningFailureException) {
            throw BridgeException(BridgeErrors.PINNING, "pinning", e.host)
        } catch (e: DeviceClockException) {
            throw BridgeException(BridgeErrors.DEVICE_CLOCK_SUSPECT)
        } catch (e: IOException) {
            throw BridgeException(BridgeErrors.NETWORK, "network")
        } catch (e: IllegalArgumentException) {
            throw BridgeException(BridgeErrors.INVALID_URL)
        }
    }

    /** Matrícula mTLS (BK-B12): cria a chave nativa e devolve o CSR, nunca a chave privada. */
    public fun createMtlsKey(generation: String, challenge: String?): MtlsKeyResult {
        val keys = config.mtlsKeys ?: throw BridgeException(BridgeErrors.UNSUPPORTED, "mTLS not configured")
        // A chave ainda não existe, então o SPKI entra pela própria cadeia da atestação (BK-B8).
        val attestationChallenge = challenge?.let {
            val jkt = session()?.jkt ?: throw BridgeException(BridgeErrors.NO_SESSION)
            attestationClientDataHash(it, jkt, null)
        }
        val created = keys.create(generation, attestationChallenge)
        val csr = Pkcs10.build(created.publicKey, sign = created.signCsr)
        return MtlsKeyResult(csr, spkiS256(created.publicKey.encoded), protectionName(created.protection), created.attestationChain)
    }

    public fun installCertificate(generation: String, chain: List<X509Certificate>): ClientIdentity {
        val keys = config.mtlsKeys ?: throw BridgeException(BridgeErrors.UNSUPPORTED, "mTLS not configured")
        val id = keys.install(generation, chain)
        identity.set(id)
        resetConnections()
        return id
    }

    public fun deleteMtls(generation: String) {
        config.mtlsKeys?.delete(generation)
        identity.set(null)
        resetConnections()
    }

    /** Atestação ligada à sessão (BK-B8). */
    public fun attest(challenge: String): AttestationResult {
        val attestor = config.attestor ?: throw BridgeException(BridgeErrors.ATTESTATION_UNAVAILABLE)
        val jkt = session()?.jkt ?: throw BridgeException(BridgeErrors.NO_SESSION)
        val spki = identity.current()?.chain?.first()?.publicKey?.encoded?.let(::spkiS256)
        val hash = attestationClientDataHash(challenge, jkt, spki)
        val a = attestor.attest(hash)
        return AttestationResult(a.format, a.evidence, a.keyId, Base64Url.encode(hash))
    }

    public fun passkeyRegister(optionsJson: String): String =
        (config.passkeys ?: throw BridgeException(BridgeErrors.UNSUPPORTED)).register(optionsJson)

    public fun passkeyAuthenticate(optionsJson: String): String =
        (config.passkeys ?: throw BridgeException(BridgeErrors.UNSUPPORTED)).authenticate(optionsJson)

    /** Fecha conexões (depois de trocar o certificado, BK-M1). */
    public fun resetConnections() {
        active?.let { it.possessio.resetConnections(it.client) }
    }

    public val serverClockOffsetSeconds: Long get() = clock.offsetSeconds

    private fun current(): Active? {
        active?.let { return it }
        val signer = try {
            config.sessionKeys.load()
        } catch (e: BridgeException) {
            throw e
        } catch (e: Exception) {
            throw BridgeException(BridgeErrors.KEY_LOST)
        } ?: return null
        return build(signer).also { active = it }
    }

    private fun build(signer: DPoPSigner): Active {
        val p = Possessio.Builder()
            .dpop(signer, clock, nonces, config.skewRetryThresholdSeconds)
            .apply {
                config.pins?.let { pins(it) }
                if (config.mtlsKeys != null || config.initialIdentity != null) mtls(identity, trustManager) else serverTrust(trustManager)
            }
            .build()
        return Active(signer, p, p.install(config.baseClient.newBuilder()).build())
    }

    private fun info(signer: DPoPSigner) = SessionInfo(signer.publicJwk.thumbprint(), protectionName(signer.protection))

    public class MtlsKeyResult(public val csr: ByteArray, public val spkiS256: String, public val protection: String, public val attestationChain: List<ByteArray>)

    public class AttestationResult(public val format: String, public val evidence: List<ByteArray>, public val keyId: String?, public val clientDataHash: String)

    public companion object {
        private val METHODS_WITH_BODY = setOf("POST", "PUT", "PATCH")
        private const val ATTEST_PREFIX = "possessio-attest-v1"
        private val B64U = Regex("^[A-Za-z0-9_-]+$")

        /** BK-B8: SHA-256("possessio-attest-v1.<challenge>.<jkt>.<spki ou ->"). */
        public fun attestationClientDataHash(challenge: String, jkt: String, spkiS256: String?): ByteArray {
            if (!B64U.matches(challenge) || !B64U.matches(jkt) || (spkiS256 != null && !B64U.matches(spkiS256))) {
                throw BridgeException(BridgeErrors.UNSUPPORTED, "attestation inputs must be base64url")
            }
            return MessageDigest.getInstance("SHA-256").digest("$ATTEST_PREFIX.$challenge.$jkt.${spkiS256 ?: "-"}".toByteArray(Charsets.US_ASCII))
        }

        public fun spkiS256(spkiDer: ByteArray): String = Base64Url.encode(MessageDigest.getInstance("SHA-256").digest(spkiDer))

        /** Origem canônica: esquema://host[:porta], porta padrão omitida. */
        public fun originOf(url: String): String {
            val htu = try { DPoP.htu(url) } catch (e: Exception) { throw BridgeException(BridgeErrors.INVALID_URL) }
            val u = URI(htu)
            val port = if (u.port >= 0) ":${u.port}" else ""
            return "${u.scheme}://${u.host}$port"
        }

        public fun protectionName(p: KeyProtection): String = when (p) {
            KeyProtection.SECURE_ENCLAVE -> "secureEnclave"
            KeyProtection.STRONGBOX -> "strongBox"
            KeyProtection.TRUSTED_ENVIRONMENT -> "trustedEnvironment"
            KeyProtection.SOFTWARE -> "software"
        }

        private fun systemTrustManager(): X509TrustManager =
            TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm()).apply { init(null as java.security.KeyStore?) }
                .trustManagers.filterIsInstance<X509TrustManager>().first()
    }
}

/** Conversão das mensagens da ponte (mapas de RN e Flutter) para os tipos do núcleo (BK-B13). */
public object BridgeMessages {
    private val b64 = Base64.getEncoder()
    private val unb64 = Base64.getDecoder()

    public fun request(m: Map<String, Any?>): BridgeRequest {
        val url = m["url"] as? String ?: throw BridgeException(BridgeErrors.INVALID_URL)
        val method = (m["method"] as? String ?: "GET").uppercase()
        val headers = (m["headers"] as? List<*>).orEmpty().mapNotNull { pair ->
            val p = pair as? List<*> ?: return@mapNotNull null
            val n = p.getOrNull(0) as? String ?: return@mapNotNull null
            val v = p.getOrNull(1) as? String ?: return@mapNotNull null
            n.lowercase() to v
        }
        val body = (m["bodyBase64"] as? String)?.let {
            try { unb64.decode(it) } catch (e: IllegalArgumentException) { throw BridgeException(BridgeErrors.UNSUPPORTED, "bad body") }
        }
        return BridgeRequest(method, url, headers, body, m["accessToken"] as? String)
    }

    public fun response(r: BridgeResponse): Map<String, Any?> = mapOf(
        "status" to r.status,
        "headers" to r.headers.map { listOf(it.first, it.second) },
        "bodyBase64" to if (r.body.isEmpty()) null else b64.encodeToString(r.body),
    )

    public fun session(s: SessionInfo): Map<String, Any?> = mapOf("jkt" to s.jkt, "protection" to s.protection)

    public fun mtlsKey(r: PossessioBridge.MtlsKeyResult): Map<String, Any?> = mapOf(
        "csrBase64" to b64.encodeToString(r.csr), "spkiS256" to r.spkiS256, "protection" to r.protection,
        "attestationChain" to r.attestationChain.map(b64::encodeToString),
    )

    public fun certificate(id: ClientIdentity): Map<String, Any?> = mapOf(
        "x5tS256" to id.x5tS256, "notAfter" to id.chain.first().notAfter.time / 1000,
    )

    public fun attestation(a: PossessioBridge.AttestationResult): Map<String, Any?> = mapOf(
        "format" to a.format, "evidence" to a.evidence.map(b64::encodeToString), "keyId" to a.keyId, "clientDataHash" to a.clientDataHash,
    )

    public fun chain(list: List<*>): List<X509Certificate> {
        val cf = java.security.cert.CertificateFactory.getInstance("X.509")
        return list.map {
            val der = try { unb64.decode(it as String) } catch (e: Exception) { throw BridgeException(BridgeErrors.UNSUPPORTED, "bad certificate") }
            cf.generateCertificate(der.inputStream()) as X509Certificate
        }
    }

    public fun error(e: Throwable): Map<String, Any?> = when (e) {
        is BridgeException -> mapOf("code" to e.code, "host" to e.host)
        else -> mapOf("code" to BridgeErrors.UNSUPPORTED, "host" to null)
    }

    /** Usado pelo módulo para montar o x5t de um certificado recebido. */
    public fun x5t(der: ByteArray): String = CertificateThumbprint.x5tS256(der)
}
