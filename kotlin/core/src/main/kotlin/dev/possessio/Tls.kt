// Copyright 2026 Under Protection
// SPDX-License-Identifier: Apache-2.0
package dev.possessio

import java.io.IOException
import java.security.cert.CertPathValidatorException
import java.security.cert.CertificateExpiredException
import java.security.cert.CertificateNotYetValidException
import java.security.cert.X509Certificate
import javax.net.ssl.SSLPeerUnverifiedException

/** Pins SPKI (RFC 7469): base64 padrão de SHA-256(SubjectPublicKeyInfo DER). */
public object Spki {
    public fun sha256Pin(certificate: X509Certificate): String = base64(sha256(certificate.publicKey.encoded))

    /** Pin bem formado: base64 padrão de exatamente 32 bytes. */
    public fun isValidPin(pin: String): Boolean = runCatching {
        Regex("^[A-Za-z0-9+/]{43}=$").matches(pin) &&
            Base64Url.decode(pin.trimEnd('=').replace('+', '-').replace('/', '_')).size == 32
    }.getOrDefault(false)

    internal fun base64(data: ByteArray): String {
        val s = Base64Url.encode(data).replace('-', '+').replace('_', '/')
        return s + "=".repeat((4 - s.length % 4) % 4)
    }
}

/** O certificado do servidor não bate com nenhum pin do host. Subclasse de IOException. */
public class PinningFailureException(public val host: String, cause: Throwable? = null) :
    SSLPeerUnverifiedException("pinning falhou para $host") {
    init {
        cause?.let { initCause(it) }
    }
}

/**
 * A validação TLS falhou por data: o relógio do aparelho provavelmente está errado.
 * Mostre mensagem de relógio; não apague identidade nem peça login.
 * @property serverOffsetSeconds deslocamento conhecido do relógio do servidor (0 se nunca houve resposta).
 */
public class DeviceClockException(
    public val serverOffsetSeconds: Long,
    cause: Throwable? = null,
    /** Classificação explícita da data, quando disponível. */
    public val status: CertificateDateStatus? = null,
) :
    IOException("relógio do aparelho provavelmente errado (offset do servidor: ${serverOffsetSeconds}s)", cause)

/** Classifica falhas de TLS em erros tipados. */
public object TlsErrors {
    /**
     * Todas as exceções ligadas a [error]: causas e suprimidas. O OkHttp tenta outras rotas
     * depois de uma falha de TLS e guarda a falha original como suprimida.
     */
    public fun related(error: Throwable): Sequence<Throwable> = sequence {
        val seen = HashSet<Throwable>()
        val queue = ArrayDeque<Throwable>().apply { add(error) }
        while (queue.isNotEmpty() && seen.size < 64) {
            val e = queue.removeFirst()
            if (!seen.add(e)) continue
            yield(e)
            e.cause?.let(queue::add)
            e.suppressed.forEach(queue::add)
        }
    }

    /** `true` se a falha veio de certificado vencido ou ainda não válido. */
    public fun isCertificateDateError(error: Throwable): Boolean = related(error).any {
        it is CertificateDateException ||
            it is CertificateExpiredException || it is CertificateNotYetValidException ||
            (it is CertPathValidatorException && (it.reason == CertPathValidatorException.BasicReason.EXPIRED ||
                it.reason == CertPathValidatorException.BasicReason.NOT_YET_VALID))
    }

    /** Status da [CertificateDateException] na cadeia de causas, se houver. */
    public fun certificateDateStatus(error: Throwable): CertificateDateStatus? =
        related(error).filterIsInstance<CertificateDateException>().firstOrNull()?.status

    /** `true` se a falha veio do CertificatePinner do OkHttp. */
    public fun isPinningFailure(error: Throwable): Boolean = related(error).any {
        it is PinningFailureException || (it is SSLPeerUnverifiedException && it.message?.startsWith("Certificate pinning failure") == true)
    }
}
