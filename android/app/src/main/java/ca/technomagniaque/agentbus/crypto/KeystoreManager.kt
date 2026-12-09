package ca.technomagniaque.agentbus.crypto

import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyInfo
import android.security.keystore.KeyProperties
import android.security.keystore.StrongBoxUnavailableException
import java.io.File
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.PrivateKey
import java.security.PublicKey
import java.security.Signature
import java.security.spec.ECGenParameterSpec

/**
 * Les deux clés ECDSA P-256 du Pixel, dans l'Android Keystore, **StrongBox exigé**, non exportables.
 *
 * - [ALIAS_TRANSPORT] `agent-pixel11pro` : client mTLS (phase 2), sans authentification par usage.
 * - [ALIAS_ORDRES] `agent-pixel11pro-ordres` : signature des ordres d'Étienne (phase 3),
 *   authentification **biométrique forte à chaque usage** (délai 0, `BIOMETRIC_STRONG`).
 *
 * Seules les CSR sortent (dossier lisible par `adb pull`) ; aucune clé privée ne quitte le Keystore.
 */
class KeystoreManager {

    class StrongBoxRequiredException(message: String, cause: Throwable? = null) : IllegalStateException(message, cause)

    companion object {
        const val ALIAS_TRANSPORT = "agent-pixel11pro"
        const val ALIAS_ORDRES = "agent-pixel11pro-ordres"
        private const val PROVIDER = "AndroidKeyStore"
    }

    private val keyStore: KeyStore = KeyStore.getInstance(PROVIDER).apply { load(null) }

    fun exists(alias: String): Boolean = keyStore.containsAlias(alias)

    /** Crée la clé si elle n'existe pas ; échoue explicitement si le Pixel n'a pas de StrongBox. */
    fun ensureKey(alias: String) {
        if (exists(alias)) return
        val builder = KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_SIGN or KeyProperties.PURPOSE_VERIFY)
            .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
            .setDigests(KeyProperties.DIGEST_SHA256)   // StrongBox : SHA-256 seulement
            .setIsStrongBoxBacked(true)
        when (alias) {
            ALIAS_TRANSPORT -> builder.setUserAuthenticationRequired(false)
            ALIAS_ORDRES -> builder
                .setUserAuthenticationRequired(true)
                .setUserAuthenticationParameters(0, KeyProperties.AUTH_BIOMETRIC_STRONG)
                .setInvalidatedByBiometricEnrollment(true)
            else -> throw IllegalArgumentException("alias inconnu : $alias")
        }
        val kpg = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, PROVIDER)
        try {
            kpg.initialize(builder.build())
            kpg.generateKeyPair()
        } catch (e: StrongBoxUnavailableException) {
            throw StrongBoxRequiredException("StrongBox indisponible : clé $alias NON créée (aucun repli logiciel)", e)
        }
        check(isStrongBox(alias)) { "la clé $alias n'est pas dans StrongBox" }
    }

    fun publicKey(alias: String): PublicKey =
        keyStore.getCertificate(alias)?.publicKey ?: throw IllegalStateException("clé $alias absente")

    private fun privateKey(alias: String): PrivateKey =
        keyStore.getKey(alias, null) as? PrivateKey ?: throw IllegalStateException("clé $alias absente")

    /** [Signature] initialisée ; pour [ALIAS_ORDRES], à utiliser dans un `BiometricPrompt.CryptoObject`. */
    fun signature(alias: String): Signature =
        Signature.getInstance("SHA256withECDSA").apply { initSign(privateKey(alias)) }

    fun isStrongBox(alias: String): Boolean {
        val key = privateKey(alias)
        val info = KeyFactory.getInstance(key.algorithm, PROVIDER).getKeySpec(key, KeyInfo::class.java)
        return info.securityLevel == KeyProperties.SECURITY_LEVEL_STRONGBOX
    }

    /** Écrit la CSR PEM de [alias] dans [dir] (`<alias>.csr`) avec une [signature] déjà autorisée. */
    fun writeCsr(alias: String, signature: Signature, dir: File): File {
        val der = Pkcs10CsrBuilder.buildDer(alias, publicKey(alias), signature)
        dir.mkdirs()
        return File(dir, "$alias.csr").apply { writeText(Pkcs10CsrBuilder.toPem(der)) }
    }

    fun describe(alias: String): String =
        if (!exists(alias)) "$alias : absente"
        else "$alias : présente, StrongBox=${isStrongBox(alias)}"
}
