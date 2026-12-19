// Copyright 2026 Under Protection
// SPDX-License-Identifier: Apache-2.0
package dev.possessio

import java.net.URI
import java.security.KeyPair
import java.security.Signature
import java.security.interfaces.ECPublicKey
import java.util.UUID
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicLong

/** Regras de formato do DPoP (RFC 9449) que cliente e servidor aplicam igual. */
public object DPoP {
    /**
     * `htu`: esquema e host em minúsculas, porta padrão omitida, caminho como enviado
     * (sem decodificar), caminho vazio vira "/", sem query e fragmento.
     */
    public fun htu(scheme: String, host: String, port: Int, encodedPath: String): String {
        val s = scheme.lowercase()
        require(s == "https" || s == "http") { "esquema não suportado" }
        require(host.isNotEmpty()) { "host vazio" }
        require(!host.endsWith(".")) { "host terminado em ponto" } // BK-P5
        var h = host.lowercase()
        if (':' in h && !h.startsWith("[")) h = "[$h]"
        val defaultPort = if (s == "https") 443 else 80
        val p = if (port < 0 || port == defaultPort) "" else ":$port"
        return "$s://$h$p${encodedPath.ifEmpty { "/" }}"
    }

    public fun htu(url: String): String {
        val u = URI(url)
        // Forma canônica apenas (BK-P5): porta com zero à esquerda ou fora de 1..65535 é recusada.
        val authority = u.rawAuthority ?: throw IllegalArgumentException("URL sem host")
        val rawPort = Regex("^(?:\\[[^\\]]*\\]|[^:]*):(\\d*)\$").find(authority)?.groupValues?.get(1)
        if (rawPort != null) {
            require(rawPort.isNotEmpty() && !(rawPort.length > 1 && rawPort[0] == '0')) { "porta não canônica" }
            require(rawPort.toIntOrNull() in 1..65_535) { "porta inválida" }
        }
        return htu(u.scheme ?: throw IllegalArgumentException("URL sem esquema"), u.host ?: throw IllegalArgumentException("URL sem host"),
            u.port, u.rawPath ?: "")
    }

    /** `ath`: base64url(SHA-256(access token em ASCII)). @throws IllegalArgumentException com byte fora do ASCII. */
    public fun ath(accessToken: String): String {
        require(accessToken.all { it.code < 0x80 }) { "access token fora do ASCII" }
        return Base64Url.encode(sha256(accessToken.toByteArray(Charsets.US_ASCII)))
    }
}

/** Onde a chave privada vive. Registre em telemetria. */
public enum class KeyProtection { STRONGBOX, TRUSTED_ENVIRONMENT, SECURE_ENCLAVE, SOFTWARE }

/** Assina proofs DPoP com ES256 (chave P-256) ou ES384 (chave P-384); o alg segue a curva de publicJwk. */
public interface DPoPSigner {
    public val publicJwk: EcPublicJwk
    public val protection: KeyProtection

    /** ECDSA sobre `message` com o hash da curva; devolve R || S (64 bytes na P-256, 96 na P-384). */
    public fun sign(message: ByteArray): ByteArray
}

/** Signer sobre JCA. Serve para chaves do Android Keystore e para chaves em software. */
public class JcaDPoPSigner(private val keyPair: KeyPair, override val protection: KeyProtection) : DPoPSigner {
    override val publicJwk: EcPublicJwk = EcPublicJwk.from(keyPair.public as ECPublicKey)

    override fun sign(message: ByteArray): ByteArray {
        val curve = publicJwk.curve
        val der = Signature.getInstance(curve.jcaSignature).run {
            initSign(keyPair.private)
            update(message)
            sign()
        }
        return EcdsaSignatures.derToJose(der, curve.size)
    }
}

/** Relógio corrigido pelo cabeçalho `Date` do servidor. */
public class ServerClock(private val nowMillis: () -> Long = System::currentTimeMillis) {
    private val offsetMillis = AtomicLong(0)

    /** Deslocamento atual do relógio do servidor em segundos (servidor − aparelho). */
    public val offsetSeconds: Long get() = offsetMillis.get() / 1000

    public fun epochSeconds(): Long = Math.floorDiv(nowMillis() + offsetMillis.get(), 1000L)

    /** Atualiza pelo `Date` (IMF-fixdate). Devolve quantos segundos o deslocamento mudou; 0 se inválido. */
    public fun update(dateHeader: String?): Long {
        val server = dateHeader?.let(::parseImfFixdate) ?: return 0
        val newOffset = server * 1000 - nowMillis()
        val old = offsetMillis.getAndSet(newOffset)
        return Math.abs(newOffset - old) / 1000
    }

    internal companion object {
        private val MONTHS = listOf("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec")

        /** "Sun, 06 Nov 1994 08:49:37 GMT" -> segundos desde a época. Sem java.time (API 26+). */
        fun parseImfFixdate(s: String): Long? {
            val p = s.split(' ')
            if (p.size != 6 || !p[0].endsWith(",") || p[5] != "GMT") return null
            val day = p[1].toIntOrNull() ?: return null
            val month = MONTHS.indexOf(p[2]) + 1
            val year = p[3].toIntOrNull() ?: return null
            val hms = p[4].split(':').map { it.toIntOrNull() ?: return null }
            if (month == 0 || hms.size != 3 || day !in 1..31 || hms[0] !in 0..23 || hms[1] !in 0..59 || hms[2] !in 0..60) return null
            // days_from_civil (Howard Hinnant)
            val y = if (month <= 2) year - 1 else year
            val era = Math.floorDiv(y, 400)
            val yoe = y - era * 400
            val doy = (153 * (if (month > 2) month - 3 else month + 9) + 2) / 5 + day - 1
            val doe = yoe * 365 + yoe / 4 - yoe / 100 + doy
            val days = era.toLong() * 146097 + doe - 719468
            return days * 86400 + hms[0] * 3600 + hms[1] * 60 + hms[2]
        }
    }
}

/** Último `DPoP-Nonce` de cada origem (esquema + host + porta). */
public class NonceStore {
    private val values = ConcurrentHashMap<String, String>()

    public operator fun get(url: String): String? = origin(url)?.let(values::get)
    public operator fun set(url: String, nonce: String) { origin(url)?.let { values[it] = nonce } }
    public fun clear(): Unit = values.clear()

    internal companion object {
        fun origin(url: String): String? = runCatching {
            val u = URI(url)
            val scheme = u.scheme.lowercase()
            val port = if (u.port >= 0) u.port else if (scheme == "https") 443 else 80
            "$scheme://${u.host.lowercase()}:$port"
        }.getOrNull()
    }
}

/** O que o servidor pediu numa resposta de erro DPoP. */
public enum class DPoPChallenge {
    USE_NONCE, INVALID_PROOF, INVALID_TOKEN, NONE;

    public companion object {
        /** 401 + `WWW-Authenticate: DPoP error=...` ou 400 + corpo JSON `{"error": ...}`. */
        public fun classify(status: Int, wwwAuthenticate: String?, body: String?): DPoPChallenge {
            val code = when (status) {
                401 -> wwwAuthenticate?.let(::dpopError)
                400 -> body?.let { Regex("\"error\"\\s*:\\s*\"([^\"]*)\"").find(it)?.groupValues?.get(1) }
                else -> null
            }
            return when (code) {
                "use_dpop_nonce" -> USE_NONCE
                "invalid_dpop_proof" -> INVALID_PROOF
                "invalid_token" -> INVALID_TOKEN
                else -> NONE
            }
        }

        internal fun dpopError(header: String): String? {
            var inDPoP = false
            var i = 0
            while (i < header.length) {
                while (i < header.length && (header[i] == ' ' || header[i] == ',')) i++
                val start = i
                while (i < header.length && header[i] != ' ' && header[i] != '=' && header[i] != ',') i++
                val token = header.substring(start, i)
                if (token.isEmpty()) break
                if (i < header.length && header[i] == '=') {
                    i++
                    val value = StringBuilder()
                    if (i < header.length && header[i] == '"') {
                        i++
                        while (i < header.length && header[i] != '"') {
                            if (header[i] == '\\') i++
                            if (i < header.length) value.append(header[i++])
                        }
                        i++
                    } else {
                        while (i < header.length && header[i] != ',') value.append(header[i++])
                    }
                    if (inDPoP && token.equals("error", ignoreCase = true)) return value.toString().trim()
                } else {
                    inDPoP = token.equals("DPoP", ignoreCase = true)
                }
            }
            return null
        }
    }
}

/** Monta proofs DPoP (RFC 9449 §4.2). Cada chamada gera um `jti` novo. */
public class DPoPProofFactory(
    public val signer: DPoPSigner,
    public val clock: ServerClock = ServerClock(),
    private val jti: () -> String = { UUID.randomUUID().toString() },
) {
    private val header: String = """{"alg":"${signer.publicJwk.alg}","jwk":${signer.publicJwk.canonicalJson()},"typ":"dpop+jwt"}"""

    /**
     * @param htu a URL da requisição; é normalizada por [DPoP.htu].
     * @param accessToken o token de `Authorization: DPoP`; `null` no token endpoint.
     */
    public fun create(method: String, htu: String, accessToken: String? = null, nonce: String? = null): String {
        val claims = StringBuilder("{")
        accessToken?.let { claims.append("\"ath\":").append(jsonString(DPoP.ath(it))).append(',') }
        claims.append("\"htm\":").append(jsonString(method.uppercase()))
        claims.append(",\"htu\":").append(jsonString(DPoP.htu(htu)))
        claims.append(",\"iat\":").append(clock.epochSeconds())
        claims.append(",\"jti\":").append(jsonString(jti()))
        nonce?.let { claims.append(",\"nonce\":").append(jsonString(it)) }
        claims.append('}')
        val input = Base64Url.encode(header.toByteArray(Charsets.UTF_8)) + "." + Base64Url.encode(claims.toString().toByteArray(Charsets.UTF_8))
        val sig = signer.sign(input.toByteArray(Charsets.US_ASCII))
        check(sig.size == 2 * signer.publicJwk.curve.size) { "${signer.publicJwk.alg} precisa de ${2 * signer.publicJwk.curve.size} bytes" }
        return input + "." + Base64Url.encode(sig)
    }

    private fun jsonString(s: String): String {
        val sb = StringBuilder("\"")
        for (c in s) when {
            c == '"' -> sb.append("\\\"")
            c == '\\' -> sb.append("\\\\")
            c < ' ' -> sb.append(String.format("\\u%04x", c.code))
            else -> sb.append(c)
        }
        return sb.append('"').toString()
    }
}
