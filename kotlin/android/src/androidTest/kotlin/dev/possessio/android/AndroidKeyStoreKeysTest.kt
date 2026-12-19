// Copyright 2026 Under Protection
// SPDX-License-Identifier: Apache-2.0
package dev.possessio.android

import androidx.test.ext.junit.runners.AndroidJUnit4
import dev.possessio.Base64Url
import dev.possessio.DPoPProofFactory
import dev.possessio.EcCurve
import dev.possessio.KeyProtection
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNull
import org.junit.Test
import org.junit.runner.RunWith

/** Roda em emulador ou aparelho: ./gradlew :possessio-android:connectedAndroidTest */
@RunWith(AndroidJUnit4::class)
class AndroidKeyStoreKeysTest {
    private val alias = "dev.possessio.test.dpop"

    @After fun cleanup() = AndroidKeyStoreKeys.delete(alias)

    @Test fun createsHardwareKeyAndSignsJoseSignatures() {
        // S-0064: P-384 no TEE por padrão, prova ES384 de 96 bytes
        val signer = AndroidKeyStoreKeys.createDPoPKey(alias)
        assertEquals(EcCurve.P384, signer.publicJwk.curve)
        assertNotEquals(KeyProtection.SECURE_ENCLAVE, signer.protection)
        repeat(20) { assertEquals(96, signer.sign("m$it".toByteArray()).size) }
        val proof = DPoPProofFactory(signer).create("GET", "https://api.example.com/x")
        assertEquals(96, Base64Url.decode(proof.split(".")[2]).size)
    }

    @Test fun p256ByChoiceSignsES256() {
        val signer = AndroidKeyStoreKeys.createDPoPKey(alias, curve = EcCurve.P256)
        assertEquals(EcCurve.P256, signer.publicJwk.curve)
        repeat(5) { assertEquals(64, signer.sign("m$it".toByteArray()).size) }
    }

    @Test fun reloadsTheSameKeyAndDeletes() {
        val created = AndroidKeyStoreKeys.createDPoPKey(alias, preferStrongBox = false)
        assertEquals(created.publicJwk, AndroidKeyStoreKeys.loadDPoPKey(alias)!!.publicJwk)
        AndroidKeyStoreKeys.delete(alias)
        assertNull(AndroidKeyStoreKeys.loadDPoPKey(alias))
    }
}
