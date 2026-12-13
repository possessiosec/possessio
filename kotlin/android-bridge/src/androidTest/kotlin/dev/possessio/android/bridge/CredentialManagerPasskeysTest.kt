// Copyright 2026 Under Protection
// SPDX-License-Identifier: Apache-2.0
package dev.possessio.android.bridge

import androidx.test.ext.junit.runners.AndroidJUnit4
import dev.possessio.bridge.BridgeErrors
import dev.possessio.bridge.BridgeException
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Test
import org.junit.runner.RunWith

/**
 * BK-B9 e BK-B10 no aparelho. Achado no emulador API 28: opções que não são JSON chegavam ao
 * Credential Manager, que lança IllegalArgumentException, e a ponte devolvia `unsupported`.
 */
@RunWith(AndroidJUnit4::class)
class CredentialManagerPasskeysTest {
    private val passkeys = CredentialManagerPasskeys { null }

    @Test fun opcoesQueNaoSaoObjetoJsonFalhamComPasskeyFailedAntesDePedirAActivity() {
        for (bad in listOf("{not json", "", "[]", "null", "\"x\"")) {
            val r = assertThrows(BridgeException::class.java) { passkeys.register(bad) }
            assertEquals(BridgeErrors.PASSKEY_FAILED, r.code)
            assertEquals("options are not a JSON object", r.message)
            val a = assertThrows(BridgeException::class.java) { passkeys.authenticate(bad) }
            assertEquals(BridgeErrors.PASSKEY_FAILED, a.code)
            assertEquals("options are not a JSON object", a.message)
        }
    }

    @Test fun semActivityFalhaComPasskeyFailed() {
        val e = assertThrows(BridgeException::class.java) { passkeys.authenticate("""{"challenge":"Y2g","rpId":"example.com"}""") }
        assertEquals(BridgeErrors.PASSKEY_FAILED, e.code)
        assertEquals("no activity", e.message)
    }
}
