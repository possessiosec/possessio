// Copyright 2026 Under Protection
// SPDX-License-Identifier: Apache-2.0
package dev.possessio.passkey

import java.io.File
import java.net.URI
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNotEquals
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows

private object V {
    val root: JsonObject =
        Json.parseToJsonElement(File(System.getProperty("possessio.passkeyVectors")).readText()).jsonObject
    fun list(k: String) = root[k]!!.jsonArray.map { it.jsonObject }
    fun strings(k: String) = root[k]!!.jsonArray.map { it.jsonPrimitive.content }
    fun s(o: JsonObject, k: String) = o[k]!!.jsonPrimitive.content
    fun sOrNull(o: JsonObject, k: String) = (o[k] as? JsonPrimitive)?.takeIf { it.isString }?.content
}

class PasskeyClientTest {
    @Test fun `PKCE igual aos vetores, inclusive o da RFC 7636`() {
        for (v in V.list("pkce")) assertEquals(V.s(v, "challenge"), Pkce.challenge(V.s(v, "verifier")))
    }

    @Test fun `verifier fora do formato é recusado`() {
        for (bad in V.strings("pkceInvalid")) assertThrows<IllegalArgumentException>(bad) { Pkce.challenge(bad) }
    }

    @Test fun `verifier e state novos com 43 caracteres`() {
        val a = Pkce.generate()
        val b = Pkce.generate()
        assertEquals(43, a.verifier.length)
        assertNotEquals(a.verifier, b.verifier)
        assertEquals(Pkce.challenge(a.verifier), a.challenge)
        assertEquals(43, AuthorizationRequest.newState().length)
        assertNotEquals(AuthorizationRequest.newState(), AuthorizationRequest.newState())
    }

    @Test fun `URL de autorização igual aos vetores (BK-W1)`() {
        for (v in V.list("authorization")) {
            val req = AuthorizationRequest(
                endpoint = V.s(v, "endpoint"), clientId = V.s(v, "clientId"), redirectUri = V.s(v, "redirectUri"),
                scope = V.s(v, "scope"), state = V.s(v, "state"), codeVerifier = V.s(v, "verifier"), dpopJkt = V.s(v, "dpopJkt"),
            )
            assertEquals(V.s(v, "url"), req.url())
        }
    }

    private fun request(endpoint: String = "https://id.example.com/auth", jkt: String = "0ZcOCORZNYy-DWpqq30jZyJGHTN0d2HglBV3uiguA4I") =
        AuthorizationRequest(endpoint, "app", "com.example.app:/cb", "openid", "st", "a".repeat(43), jkt)

    @Test fun `endpoint inválido é recusado`() {
        for (v in V.list("authorizationInvalid")) {
            assertThrows<IllegalArgumentException>(V.s(v, "reason")) { request(endpoint = V.s(v, "endpoint")).url() }
        }
    }

    @Test fun `dpop_jkt que não é thumbprint SHA-256 é recusado`() {
        for (bad in V.strings("badJkt")) assertThrows<IllegalArgumentException>(bad) { request(jkt = bad).url() }
    }

    @Test fun `thumbprint da chave DPoP vai no dpop_jkt`() {
        val jwk = dev.possessio.EcPublicJwk(ByteArray(32) { 1 }, ByteArray(32) { 2 })
        val url = AuthorizationRequest.forKey("https://id.example.com/auth", "app", "com.example.app:/cb", "openid", jwk).url()
        assertTrue(url.endsWith("&dpop_jkt=" + jwk.thumbprint()))
    }

    @Test fun `retorno do navegador igual aos vetores`() {
        for (v in V.list("callbacks")) {
            val expected = V.s(v, "outcome")
            val url = V.s(v, "url")
            val result = runCatching {
                AuthorizationResponse.parse(url, V.s(v, "redirectUri"), V.s(v, "state"), V.sOrNull(v, "issuer"))
            }
            when {
                expected == "refused" -> assertTrue(result.exceptionOrNull() is AuthorizationResponseException, url)
                expected.startsWith("code:") ->
                    assertEquals(AuthorizationResponse.Code(expected.removePrefix("code:")), result.getOrThrow(), url)
                else -> assertEquals(AuthorizationResponse.Error(expected.removePrefix("error:")), result.getOrThrow(), url)
            }
        }
    }

    @Test fun `erro e toString não levam o código (BK-W8)`() {
        val code = "SplxlOBeZQQYbYS6WxSbIA"
        val e = assertThrows<AuthorizationResponseException> {
            AuthorizationResponse.parse("com.example.app:/cb?code=$code&state=x", "com.example.app:/cb", "st", null)
        }
        assertFalse(e.toString().contains(code) || e.toString().contains("st"))
        assertFalse(AuthorizationResponse.Code(code).toString().contains(code))
        assertFalse(request().toString().contains("a".repeat(43)))
    }

    @Test fun `corpo do pedido de token igual aos vetores (BK-W2)`() {
        for (v in V.list("tokenRequest")) {
            assertEquals(
                V.s(v, "body"),
                TokenRequest.authorizationCode(V.s(v, "code"), V.s(v, "redirectUri"), V.s(v, "clientId"), V.s(v, "verifier")),
            )
        }
    }

    @Test fun `URL gerada é URI válida`() {
        URI(request().url())
    }
}
