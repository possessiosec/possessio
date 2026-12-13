// Copyright 2026 Under Protection
// SPDX-License-Identifier: Apache-2.0
package dev.possessio.passkey

import dev.possessio.Base64Url
import dev.possessio.EcPublicJwk
import java.net.URI
import java.net.URISyntaxException
import java.security.MessageDigest
import java.security.SecureRandom

private val random = SecureRandom()

private fun randomB64u(n: Int): String = Base64Url.encode(ByteArray(n).also(random::nextBytes))

private fun isUnreserved(c: Char) =
    c in 'A'..'Z' || c in 'a'..'z' || c in '0'..'9' || c == '-' || c == '.' || c == '_' || c == '~'

/** Percent-encoding da RFC 3986 do §2.1: só os não reservados ficam; espaço vira `%20`. */
internal fun pct(s: String): String = buildString {
    for (b in s.toByteArray(Charsets.UTF_8)) {
        val c = (b.toInt() and 0xff).toChar()
        if (c.code < 0x80 && isUnreserved(c)) append(c) else append('%').append("%02X".format(b.toInt() and 0xff))
    }
}

private fun form(pairs: List<Pair<String, String>>) = pairs.joinToString("&") { (k, v) -> "${pct(k)}=${pct(v)}" }

internal fun isThumbprint(s: String) =
    s.length == 43 && s.all { it in 'A'..'Z' || it in 'a'..'z' || it in '0'..'9' || it == '-' || it == '_' } &&
        s[42] in "AEIMQUYcgkosw048"

/** PKCE S256 (RFC 7636); `plain` não existe aqui. */
public class Pkce private constructor(public val verifier: String) {
    public val challenge: String = challenge(verifier)

    override fun toString(): String = "Pkce(S256)"

    public companion object {
        /** Verifier novo: base64url de 32 bytes aleatórios (43 caracteres). */
        public fun generate(): Pkce = Pkce(randomB64u(32))

        /** base64url(SHA-256(ASCII(verifier))); recusa verifier fora de 43..128 não reservados. */
        public fun challenge(verifier: String): String {
            require(verifier.length in 43..128 && verifier.all { it.code < 0x80 && isUnreserved(it) }) { "code_verifier fora do formato" }
            return Base64Url.encode(MessageDigest.getInstance("SHA-256").digest(verifier.toByteArray(Charsets.US_ASCII)))
        }
    }
}

/**
 * Pedido de autorização para o navegador do sistema (Custom Tabs no Android) com PKCE e
 * `dpop_jkt` = thumbprint da chave DPoP da sessão (BK-W1). Guarde [state] e [codeVerifier]
 * até o retorno; `toString` não mostra o verifier.
 */
public class AuthorizationRequest(
    public val endpoint: String,
    public val clientId: String,
    public val redirectUri: String,
    public val scope: String,
    public val state: String,
    public val codeVerifier: String,
    public val dpopJkt: String,
) {
    /** URL a abrir no navegador, no formato do §2.1. */
    public fun url(): String {
        val uri = try { URI(endpoint) } catch (e: URISyntaxException) { throw IllegalArgumentException("endpoint inválido") }
        require(uri.isAbsolute && uri.scheme.equals("https", ignoreCase = true) && uri.rawFragment == null && endpoint.indexOf('#') < 0) {
            "endpoint precisa ser https absoluto sem fragmento"
        }
        uri.rawQuery?.split('&')?.forEach { p ->
            require(p.substringBefore('=') !in RESERVED) { "endpoint já tem parâmetro do pedido" }
        }
        require(isThumbprint(dpopJkt)) { "dpop_jkt precisa ser thumbprint SHA-256" }
        val params = buildList {
            add("response_type" to "code")
            add("client_id" to clientId)
            add("redirect_uri" to redirectUri)
            if (scope.isNotEmpty()) add("scope" to scope)
            add("state" to state)
            add("code_challenge" to Pkce.challenge(codeVerifier))
            add("code_challenge_method" to "S256")
            add("dpop_jkt" to dpopJkt)
        }
        return endpoint + (if (uri.rawQuery != null) "&" else "?") + form(params)
    }

    override fun toString(): String = "AuthorizationRequest(endpoint=$endpoint, clientId=$clientId)"

    public companion object {
        private val RESERVED = setOf(
            "response_type", "client_id", "redirect_uri", "scope", "state", "code_challenge", "code_challenge_method", "dpop_jkt",
        )

        /** `state` novo: base64url de 32 bytes aleatórios. */
        public fun newState(): String = randomB64u(32)

        /** Pedido com verifier e state novos, preso à chave DPoP da sessão. */
        public fun forKey(endpoint: String, clientId: String, redirectUri: String, scope: String, dpopKey: EcPublicJwk): AuthorizationRequest =
            AuthorizationRequest(endpoint, clientId, redirectUri, scope, newState(), Pkce.generate().verifier, dpopKey.thumbprint())
    }
}

/** Retorno recusado. A mensagem é só o motivo: nunca leva código, state nem URL (BK-W8). */
public class AuthorizationResponseException(public val reason: Reason) : Exception(reason.name) {
    public enum class Reason { MALFORMED, REDIRECT_MISMATCH, DUPLICATE_PARAMETER, STATE_MISMATCH, ISSUER_MISMATCH, MISSING_CODE }
}

/** Resultado do retorno do navegador. */
public sealed class AuthorizationResponse {
    /** Código de autorização, a resgatar com proof DPoP da mesma chave (BK-W2). */
    public class Code(public val code: String) : AuthorizationResponse() {
        override fun equals(other: Any?): Boolean = other is Code && other.code == code
        override fun hashCode(): Int = code.hashCode()
        override fun toString(): String = "Code(***)"
    }

    /** O servidor recusou; só o código de erro OAuth. */
    public data class Error(val error: String) : AuthorizationResponse()

    public companion object {
        /**
         * Lê o retorno: mesmo esquema, host, porta e caminho do [redirectUri], cada parâmetro uma
         * vez, `state` igual e, com [issuer], `iss` presente e igual (RFC 9207).
         */
        public fun parse(callback: String, redirectUri: String, expectedState: String, issuer: String? = null): AuthorizationResponse {
            val got = uri(callback)
            val want = uri(redirectUri)
            fun base(u: URI) = listOf(u.scheme?.lowercase(), u.rawAuthority?.lowercase(), u.rawPath ?: u.rawSchemeSpecificPart.substringBefore('?'))
            if (base(got) != base(want)) throw fail(AuthorizationResponseException.Reason.REDIRECT_MISMATCH)
            val params = HashMap<String, String>()
            got.rawQuery?.split('&')?.filter { it.isNotEmpty() }?.forEach { p ->
                val k = decode(p.substringBefore('='))
                val v = decode(p.substringAfter('=', ""))
                if (params.put(k, v) != null) throw fail(AuthorizationResponseException.Reason.DUPLICATE_PARAMETER)
            }
            if (!constantTimeEquals(params["state"], expectedState)) throw fail(AuthorizationResponseException.Reason.STATE_MISMATCH)
            if (issuer != null && !constantTimeEquals(params["iss"], issuer)) throw fail(AuthorizationResponseException.Reason.ISSUER_MISMATCH)
            params["error"]?.let { return Error(it) }
            val code = params["code"]
            if (code.isNullOrEmpty()) throw fail(AuthorizationResponseException.Reason.MISSING_CODE)
            return Code(code)
        }

        private fun fail(r: AuthorizationResponseException.Reason) = AuthorizationResponseException(r)

        private fun uri(s: String) = try { URI(s) } catch (e: URISyntaxException) { throw fail(AuthorizationResponseException.Reason.MALFORMED) }

        private fun decode(s: String): String {
            val out = java.io.ByteArrayOutputStream()
            var i = 0
            while (i < s.length) {
                val c = s[i]
                if (c == '%') {
                    if (i + 3 > s.length) throw fail(AuthorizationResponseException.Reason.MALFORMED)
                    val h = s.substring(i + 1, i + 3).toIntOrNull(16) ?: throw fail(AuthorizationResponseException.Reason.MALFORMED)
                    out.write(h)
                    i += 3
                } else {
                    out.write(c.toString().toByteArray(Charsets.UTF_8))
                    i++
                }
            }
            val bytes = out.toByteArray()
            val decoder = Charsets.UTF_8.newDecoder()
            return try { decoder.decode(java.nio.ByteBuffer.wrap(bytes)).toString() } catch (e: java.nio.charset.CharacterCodingException) {
                throw fail(AuthorizationResponseException.Reason.MALFORMED)
            }
        }

        private fun constantTimeEquals(a: String?, b: String): Boolean =
            a != null && MessageDigest.isEqual(a.toByteArray(Charsets.UTF_8), b.toByteArray(Charsets.UTF_8))
    }
}

/** Corpo do pedido de token (BK-W2). Envie com proof DPoP da chave cujo thumbprint foi no `dpop_jkt`. */
public object TokenRequest {
    public fun authorizationCode(code: String, redirectUri: String, clientId: String, codeVerifier: String): String {
        Pkce.challenge(codeVerifier) // confere o formato
        return form(
            listOf(
                "grant_type" to "authorization_code", "code" to code, "redirect_uri" to redirectUri,
                "client_id" to clientId, "code_verifier" to codeVerifier,
            ),
        )
    }
}
