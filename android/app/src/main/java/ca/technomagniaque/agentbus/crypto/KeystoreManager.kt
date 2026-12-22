package ca.technomagniaque.agentbus.crypto

import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyInfo
import android.security.keystore.KeyProperties
import android.security.keystore.StrongBoxUnavailableException
import ca.technomagniaque.agentbus.federation.IdentifiantsZone
import ca.technomagniaque.agentbus.tls.ClientIdentity
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.PrivateKey
import java.security.PublicKey
import java.security.Signature
import java.security.cert.X509Certificate
import java.security.spec.ECGenParameterSpec

/**
 * Dérivation neutre des alias Keystore et des CN de certificat à partir de l'identité de zone
 * (`telephone-<machine>` ou tout identifiant valide attribué à l'inscription).
 */
object KeyAliases {
    fun tlsAlias(identiteMachine: String): String {
        val id = IdentifiantsZone.validerSlug(identiteMachine, "identiteMachine")
        return "$id-tls"
    }

    fun ordresAlias(identiteMachine: String, generation: Int = 1): String {
        val id = IdentifiantsZone.validerSlug(identiteMachine, "identiteMachine")
        require(generation >= 1) { "génération invalide : $generation" }
        return if (generation <= 1) "$id-ordres" else "$id-ordres-$generation"
    }

    fun generationOrdres(identiteMachine: String, alias: String): Int? {
        val base = "${IdentifiantsZone.validerSlug(identiteMachine, "identiteMachine")}-ordres"
        return when {
            alias == base -> 1
            alias.startsWith("$base-") -> alias.removePrefix("$base-").toIntOrNull()?.takeIf { it >= 2 }
            else -> null
        }
    }

    fun isOrdres(identiteMachine: String, alias: String): Boolean = generationOrdres(identiteMachine, alias) != null

    fun commonName(identiteMachine: String, alias: String): String {
        val id = IdentifiantsZone.validerSlug(identiteMachine, "identiteMachine")
        return when {
            alias == tlsAlias(id) -> id
            isOrdres(id, alias) -> ordresAlias(id, 1)
            else -> throw IllegalArgumentException("alias inconnu pour $id : $alias")
        }
    }
}

/**
 * Gestion des clés ECDSA P-256 non exportables dans l'Android Keystore (StrongBox par défaut).
 *
 * - Clé TLS (`<identite>-tls`) : mTLS vers la passerelle (`DIGEST_NONE` + `DIGEST_SHA256`, sans
 *   authentification par usage).
 * - Clé d'ordres (`<identite>-ordres`, générations `-2`, `-3`…) : authentification biométrique
 *   forte à chaque signature (`BIOMETRIC_STRONG`, invalidée si une biométrie est ajoutée).
 * - Suppression ciblée uniquement via [supprimerClesZone] lors de l'action confirmée « Quitter cette zone ».
 */
class KeystoreManager {

    class StrongBoxRequiredException(message: String, cause: Throwable? = null) : IllegalStateException(message, cause)

    companion object {
        private const val PROVIDER = "AndroidKeyStore"
    }

    private val keyStore: KeyStore = KeyStore.getInstance(PROVIDER).apply { load(null) }

    fun exists(alias: String): Boolean = keyStore.containsAlias(alias)

    fun ordresPresentes(identiteMachine: String): List<String> =
        keyStore.aliases().toList()
            .filter { KeyAliases.isOrdres(identiteMachine, it) }
            .sortedBy { KeyAliases.generationOrdres(identiteMachine, it) }

    fun ordresAlias(identiteMachine: String): String =
        ordresPresentes(identiteMachine).lastOrNull() ?: KeyAliases.ordresAlias(identiteMachine, 1)

    fun prochaineGenerationOrdres(identiteMachine: String): String {
        val courante = KeyAliases.generationOrdres(identiteMachine, ordresAlias(identiteMachine)) ?: 1
        return KeyAliases.ordresAlias(identiteMachine, courante + 1)
    }

    /** Vrai si [alias] a été invalidée (nouvelle biométrie enregistrée depuis sa création). */
    fun estInvalidee(alias: String): Boolean = try {
        Signature.getInstance("SHA256withECDSA").initSign(privateKey(alias))
        false
    } catch (_: android.security.keystore.KeyPermanentlyInvalidatedException) {
        true
    }

    fun ensureKey(identiteMachine: String, alias: String, attestationChallenge: ByteArray? = null) {
        if (exists(alias)) return
        val estTls = alias == KeyAliases.tlsAlias(identiteMachine)
        val estOrdres = KeyAliases.isOrdres(identiteMachine, alias)
        require(estTls || estOrdres) { "alias inconnu pour $identiteMachine : $alias" }

        val builder = KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_SIGN or KeyProperties.PURPOSE_VERIFY)
            .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
            .setIsStrongBoxBacked(true)
        if (attestationChallenge != null) builder.setAttestationChallenge(attestationChallenge)
        if (estTls) {
            builder
                .setDigests(KeyProperties.DIGEST_NONE, KeyProperties.DIGEST_SHA256)
                .setUserAuthenticationRequired(false)
        } else {
            builder
                .setDigests(KeyProperties.DIGEST_SHA256)
                .setUserAuthenticationRequired(true)
                .setUserAuthenticationParameters(0, KeyProperties.AUTH_BIOMETRIC_STRONG)
                .setInvalidatedByBiometricEnrollment(true)
        }
        val kpg = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, PROVIDER)
        try {
            kpg.initialize(builder.build())
            kpg.generateKeyPair()
        } catch (e: StrongBoxUnavailableException) {
            throw StrongBoxRequiredException("StrongBox indisponible : clé $alias NON créée", e)
        }
        check(isStrongBox(alias)) { "la clé $alias n'est pas dans StrongBox" }
    }

    fun certificateChain(alias: String): List<X509Certificate> =
        keyStore.getCertificateChain(alias)?.map { it as X509Certificate } ?: emptyList()

    fun keyInfo(alias: String): KeyInfo {
        val key = privateKey(alias)
        return KeyFactory.getInstance(key.algorithm, PROVIDER).getKeySpec(key, KeyInfo::class.java)
    }

    fun publicKey(alias: String): PublicKey =
        keyStore.getCertificate(alias)?.publicKey ?: throw IllegalStateException("clé $alias absente")

    private fun privateKey(alias: String): PrivateKey =
        keyStore.getKey(alias, null) as? PrivateKey ?: throw IllegalStateException("clé $alias absente")

    fun signature(alias: String): Signature =
        Signature.getInstance("SHA256withECDSA").apply { initSign(privateKey(alias)) }

    fun isStrongBox(alias: String): Boolean {
        val key = privateKey(alias)
        val info = KeyFactory.getInstance(key.algorithm, PROVIDER).getKeySpec(key, KeyInfo::class.java)
        return info.securityLevel == KeyProperties.SECURITY_LEVEL_STRONGBOX
    }

    fun importerChaine(alias: String, chaine: Array<X509Certificate>) {
        val key = privateKey(alias)
        keyStore.setKeyEntry(alias, key, null, chaine)
    }

    fun tlsIdentity(aliasTls: String): ClientIdentity {
        check(exists(aliasTls)) { "clé $aliasTls absente" }
        return ClientIdentity(
            alias = aliasTls,
            privateKey = { privateKey(aliasTls) },
            chain = {
                keyStore.getCertificateChain(aliasTls)
                    ?.map { it as X509Certificate }?.toTypedArray()
                    ?: throw IllegalStateException("chaîne de $aliasTls absente")
            },
        )
    }

    /** Efface toutes les clés matérielles liées à [identiteMachine] lors de « Quitter cette zone ». */
    fun supprimerClesZone(identiteMachine: String) {
        val cibles = (listOf(KeyAliases.tlsAlias(identiteMachine)) + ordresPresentes(identiteMachine)).distinct()
        for (alias in cibles) {
            if (exists(alias)) keyStore.deleteEntry(alias)
        }
    }
}
