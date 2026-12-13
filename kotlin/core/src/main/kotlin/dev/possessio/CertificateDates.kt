// Copyright 2026 Under Protection
// SPDX-License-Identifier: Apache-2.0
package dev.possessio

import java.net.Socket
import java.security.cert.CertificateException
import java.security.cert.CertificateExpiredException
import java.security.cert.CertificateNotYetValidException
import java.security.cert.X509Certificate
import java.util.Date
import javax.net.ssl.SSLEngine
import javax.net.ssl.X509ExtendedTrustManager
import javax.net.ssl.X509TrustManager

/** Situação de datas de uma cadeia diante do relógio do aparelho. */
public enum class CertificateDateStatus {
    VALID,

    /** Algum certificado ainda não vale: relógio do aparelho provavelmente atrasado. */
    NOT_YET_VALID,

    /** Algum certificado venceu: relógio adiantado, ou servidor vencido de fato. */
    EXPIRED,
}

/**
 * Classifica explicitamente erro de data (BK-C9) com `checkValidity()`. No Android o PKIX
 * costuma devolver só "Trust anchor for certification path not found", sem falar de data.
 */
public object CertificateDateClassifier {
    public fun classify(chain: List<X509Certificate>, nowMillis: Long = System.currentTimeMillis()): CertificateDateStatus {
        val now = Date(nowMillis)
        for (c in chain) {
            try {
                c.checkValidity(now)
            } catch (_: CertificateNotYetValidException) {
                return CertificateDateStatus.NOT_YET_VALID
            } catch (_: CertificateExpiredException) {
                return CertificateDateStatus.EXPIRED
            }
        }
        return CertificateDateStatus.VALID
    }
}

/** Recusa do servidor causada pela data de algum certificado da cadeia, não pelo certificado em si. */
public class CertificateDateException(public val status: CertificateDateStatus, cause: Throwable?) :
    CertificateException("certificado do servidor fora da validade: ${status.name.lowercase()}", cause)

/**
 * Embrulha o TrustManager do app: se ele recusar a cadeia e alguma data estiver fora da validade
 * pelo relógio do aparelho, a recusa vira [CertificateDateException]. Erro de data nunca deve ser
 * tratado como certificado recusado (não apague identidade, mostre mensagem de relógio).
 */
public class DateAwareTrustManager(
    private val delegate: X509TrustManager,
    private val nowMillis: () -> Long = System::currentTimeMillis,
) : X509ExtendedTrustManager() {
    private inline fun guard(chain: Array<out X509Certificate>?, check: () -> Unit) {
        try {
            check()
        } catch (e: CertificateException) {
            if (e is CertificateDateException) throw e
            val status = CertificateDateClassifier.classify(chain?.toList().orEmpty(), nowMillis())
            if (status != CertificateDateStatus.VALID) throw CertificateDateException(status, e)
            throw e
        }
    }

    override fun checkServerTrusted(chain: Array<out X509Certificate>?, authType: String?): Unit =
        guard(chain) { delegate.checkServerTrusted(chain, authType) }

    override fun checkServerTrusted(chain: Array<out X509Certificate>?, authType: String?, socket: Socket?): Unit = guard(chain) {
        (delegate as? X509ExtendedTrustManager)?.checkServerTrusted(chain, authType, socket) ?: delegate.checkServerTrusted(chain, authType)
    }

    override fun checkServerTrusted(chain: Array<out X509Certificate>?, authType: String?, engine: SSLEngine?): Unit = guard(chain) {
        (delegate as? X509ExtendedTrustManager)?.checkServerTrusted(chain, authType, engine) ?: delegate.checkServerTrusted(chain, authType)
    }

    override fun checkClientTrusted(chain: Array<out X509Certificate>?, authType: String?): Unit = delegate.checkClientTrusted(chain, authType)

    override fun checkClientTrusted(chain: Array<out X509Certificate>?, authType: String?, socket: Socket?): Unit =
        (delegate as? X509ExtendedTrustManager)?.checkClientTrusted(chain, authType, socket) ?: delegate.checkClientTrusted(chain, authType)

    override fun checkClientTrusted(chain: Array<out X509Certificate>?, authType: String?, engine: SSLEngine?): Unit =
        (delegate as? X509ExtendedTrustManager)?.checkClientTrusted(chain, authType, engine) ?: delegate.checkClientTrusted(chain, authType)

    override fun getAcceptedIssuers(): Array<X509Certificate> = delegate.acceptedIssuers
}
