package ca.technomagniaque.agentbus.crypto

import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyInfo
import android.security.keystore.KeyProperties
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.MessageDigest
import java.security.PrivateKey
import java.security.Signature
import java.security.spec.ECGenParameterSpec

/**
 * Diagnostic sans risque (phase 2) : la pile TLS (Conscrypt comme Bouncy Castle JSSE) signe le
 * CertificateVerify de TLS 1.3 en « NONEwithECDSA » sur le condensé. La clé `agent-pixel11pro`
 * n'autorise que SHA-256. Ce test répond, sur le vrai téléphone, à deux questions :
 *  1. la clé actuelle accepte-t-elle NONEwithECDSA ? (attendu : non)
 *  2. StrongBox accepte-t-il une clé EC P-256 avec DIGEST_NONE ? (clé de test dédiée, gardée,
 *     alias [TEST_ALIAS] ; les clés existantes ne sont jamais modifiées).
 */
object StrongBoxDiagnostic {
    const val TEST_ALIAS = "agentbus-test-digest-none"

    fun run(): String = buildString {
        val ks = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        val digest = MessageDigest.getInstance("SHA-256").digest("diagnostic agentbus".toByteArray())
        append("1. ${KeystoreManager.ALIAS_TRANSPORT} + NONEwithECDSA : ")
        append(tryNone(ks.getKey(KeystoreManager.ALIAS_TRANSPORT, null) as? PrivateKey, digest))
        append("\n1b. ${KeystoreManager.ALIAS_TLS} + NONEwithECDSA : ")
        append(tryNone(ks.getKey(KeystoreManager.ALIAS_TLS, null) as? PrivateKey, digest, ks.getCertificate(KeystoreManager.ALIAS_TLS)?.publicKey))
        append("\n2. StrongBox + DIGEST_NONE (clé de test) : ")
        append(
            try {
                if (!ks.containsAlias(TEST_ALIAS)) {
                    val spec = KeyGenParameterSpec.Builder(TEST_ALIAS, KeyProperties.PURPOSE_SIGN)
                        .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
                        .setDigests(KeyProperties.DIGEST_NONE, KeyProperties.DIGEST_SHA256)
                        .setIsStrongBoxBacked(true)
                        .build()
                    KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, "AndroidKeyStore")
                        .apply { initialize(spec) }.generateKeyPair()
                }
                val key = ks.getKey(TEST_ALIAS, null) as PrivateKey
                val level = KeyFactory.getInstance(key.algorithm, "AndroidKeyStore")
                    .getKeySpec(key, KeyInfo::class.java).securityLevel
                val strongBox = level == KeyProperties.SECURITY_LEVEL_STRONGBOX
                "création OK (StrongBox=$strongBox), signature : " + tryNone(key, digest, ks.getCertificate(TEST_ALIAS).publicKey)
            } catch (e: Exception) {
                "REFUSÉ — ${e.javaClass.simpleName}: ${e.message}"
            }
        )
    }

    private fun tryNone(key: PrivateKey?, digest: ByteArray, pub: java.security.PublicKey? = null): String {
        if (key == null) return "clé absente"
        return try {
            val sig = Signature.getInstance("NONEwithECDSA").apply { initSign(key); update(digest) }.sign()
            val ok = pub?.let { Signature.getInstance("NONEwithECDSA").apply { initVerify(it); update(digest) }.verify(sig) }
            "ACCEPTÉ" + (ok?.let { " (vérification=$it)" } ?: "")
        } catch (e: Exception) {
            "REFUSÉ — ${e.javaClass.simpleName}: ${e.message}"
        }
    }
}
