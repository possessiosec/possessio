// Copyright 2026 Under Protection
// SPDX-License-Identifier: Apache-2.0
package dev.possessio.android

import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyInfo
import android.security.keystore.KeyPermanentlyInvalidatedException
import android.security.keystore.KeyProperties
import android.security.keystore.StrongBoxUnavailableException
import dev.possessio.ClientIdentity
import dev.possessio.DPoPSigner
import dev.possessio.JcaDPoPSigner
import dev.possessio.KeyProtection
import java.security.KeyFactory
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.PrivateKey
import java.security.ProviderException
import java.security.UnrecoverableKeyException
import java.security.cert.X509Certificate
import java.security.spec.ECGenParameterSpec

/**
 * A chave sumiu ou ficou inutilizável (restore, reset de segurança, bug de fabricante).
 * Trate como chave perdida: apague tokens e leve ao login. Nunca repita em loop.
 */
public class KeyLostException(message: String, cause: Throwable? = null) : Exception(message, cause)

/**
 * Chaves EC P-256 no Android Keystore: StrongBox quando o aparelho tiver, TEE nos demais.
 * Não exportáveis, sem biometria por uso, fora de qualquer backup.
 */
public object AndroidKeyStoreKeys {
    private const val PROVIDER = "AndroidKeyStore"
    private fun keyStore(): KeyStore = KeyStore.getInstance(PROVIDER).apply { load(null) }

    /**
     * Cria a chave DPoP da sessão, apagando a anterior com o mesmo alias. Chame no início do login.
     * @param preferStrongBox StrongBox é mais forte e mais lento (dezenas a centenas de ms por assinatura).
     *   Meça em aparelhos de entrada; para o DPoP, que assina toda requisição, TEE pode ser a escolha.
     */
    public fun createDPoPKey(alias: String, preferStrongBox: Boolean = true): DPoPSigner {
        delete(alias)
        val kp = generate(alias, preferStrongBox) { spec -> spec.setDigests(KeyProperties.DIGEST_SHA256) }
        return JcaDPoPSigner(kp, protectionOf(kp.private))
    }

    /** Chave DPoP existente, ou `null`. @throws KeyLostException se a entrada existe mas não abre. */
    public fun loadDPoPKey(alias: String): DPoPSigner? = loadKeyPair(alias)?.let { JcaDPoPSigner(it, protectionOf(it.private)) }

    /**
     * Cria a chave do mTLS com o desafio da matrícula na Key Attestation.
     * DIGEST_NONE é exigido pela pilha TLS (Conscrypt assina o hash já calculado); alguns StrongBox
     * não aceitam esse modo no handshake: teste em aparelho e use `preferStrongBox = false` se falhar.
     */
    public fun createMtlsKey(alias: String, attestationChallenge: ByteArray?, preferStrongBox: Boolean = true): KeyPair {
        delete(alias)
        return generate(alias, preferStrongBox) { spec ->
            spec.setDigests(KeyProperties.DIGEST_NONE, KeyProperties.DIGEST_SHA256)
            if (attestationChallenge != null && Build.VERSION.SDK_INT >= Build.VERSION_CODES.N) spec.setAttestationChallenge(attestationChallenge)
        }
    }

    /** Cadeia da Key Attestation (DER), enviada ao servidor na matrícula. */
    public fun attestationChain(alias: String): List<ByteArray> = keyStore().getCertificateChain(alias)?.map { it.encoded } ?: emptyList()

    /** Identidade mTLS: chave do Keystore + cadeia emitida pela CA (guarde a cadeia fora do Auto Backup). */
    public fun mtlsIdentity(alias: String, issuedChain: List<X509Certificate>): ClientIdentity? {
        val key = privateKey(alias) ?: return null
        return ClientIdentity(key, issuedChain)
    }

    public fun delete(alias: String) {
        val ks = keyStore()
        if (ks.containsAlias(alias)) ks.deleteEntry(alias)
    }

    /** Onde a chave está de fato. Registre em telemetria. */
    public fun protectionOf(key: PrivateKey): KeyProtection {
        val info = runCatching { KeyFactory.getInstance(key.algorithm, PROVIDER).getKeySpec(key, KeyInfo::class.java) }.getOrNull()
            ?: return KeyProtection.SOFTWARE
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            return when (info.securityLevel) {
                KeyProperties.SECURITY_LEVEL_STRONGBOX -> KeyProtection.STRONGBOX
                KeyProperties.SECURITY_LEVEL_TRUSTED_ENVIRONMENT, KeyProperties.SECURITY_LEVEL_UNKNOWN_SECURE -> KeyProtection.TRUSTED_ENVIRONMENT
                else -> KeyProtection.SOFTWARE
            }
        }
        @Suppress("DEPRECATION")
        return if (info.isInsideSecureHardware) KeyProtection.TRUSTED_ENVIRONMENT else KeyProtection.SOFTWARE
    }

    private fun privateKey(alias: String): PrivateKey? = try {
        keyStore().getKey(alias, null) as? PrivateKey
    } catch (e: UnrecoverableKeyException) {
        throw KeyLostException("chave $alias ilegível", e)
    }

    private fun loadKeyPair(alias: String): KeyPair? = try {
        val entry = keyStore().getEntry(alias, null) as? KeyStore.PrivateKeyEntry ?: return null
        KeyPair(entry.certificate.publicKey, entry.privateKey)
    } catch (e: UnrecoverableKeyException) {
        throw KeyLostException("chave $alias ilegível", e)
    } catch (e: KeyPermanentlyInvalidatedException) {
        throw KeyLostException("chave $alias invalidada", e)
    } catch (e: ProviderException) {
        throw KeyLostException("Keystore recusou a chave $alias", e)
    }

    private fun generate(alias: String, preferStrongBox: Boolean, configure: (KeyGenParameterSpec.Builder) -> Unit): KeyPair {
        fun attempt(strongBox: Boolean): KeyPair {
            val spec = KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_SIGN)
                .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
                .setUserAuthenticationRequired(false)
                .also(configure)
                .apply { if (strongBox && Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) setIsStrongBoxBacked(true) }
                .build()
            return KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, PROVIDER).apply { initialize(spec) }.generateKeyPair()
        }
        if (preferStrongBox && Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            try {
                return attempt(strongBox = true)
            } catch (_: StrongBoxUnavailableException) {
                // cai para o TEE
            }
        }
        return attempt(strongBox = false)
    }
}
