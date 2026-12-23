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
import java.security.ProviderException
import java.security.PublicKey
import java.security.Signature
import java.security.cert.X509Certificate
import java.security.spec.ECGenParameterSpec

/**
 * Dérivation neutre des alias Keystore et des CN de certificat à partir du nom de machine (`<id>`,
 * ex. `mobile-x7k2` ou remplaçant `mobile-g.r2`), en gardant strictement distincts `machine`
 * et `CN` (`telephone-<id>` / `telephone-<id>-ordres`, A24).
 */
object KeyAliases {
    fun cnTls(identiteMachine: String): String {
        val machine = IdentifiantsZone.validerNomMachine(identiteMachine)
        return "telephone-$machine"
    }

    fun cnOrdres(identiteMachine: String): String = "${cnTls(identiteMachine)}-ordres"

    fun tlsAlias(identiteMachine: String): String = "${cnTls(identiteMachine)}-tls"

    fun ordresAlias(identiteMachine: String, generation: Int = 1): String {
        val base = cnOrdres(identiteMachine)
        require(generation >= 1) { "génération invalide : $generation" }
        return if (generation <= 1) base else "$base-$generation"
    }

    fun generationOrdres(identiteMachine: String, alias: String): Int? {
        val base = cnOrdres(identiteMachine)
        return when {
            alias == base -> 1
            alias.startsWith("$base-") -> alias.removePrefix("$base-").toIntOrNull()?.takeIf { it >= 2 }
            else -> null
        }
    }

    fun isOrdres(identiteMachine: String, alias: String): Boolean = generationOrdres(identiteMachine, alias) != null

    fun commonName(identiteMachine: String, alias: String): String {
        val machine = IdentifiantsZone.validerNomMachine(identiteMachine)
        return when {
            alias == tlsAlias(machine) -> cnTls(machine)
            isOrdres(machine, alias) -> cnOrdres(machine)
            else -> throw IllegalArgumentException("alias inconnu pour $machine : $alias")
        }
    }
}

/** Niveau matériel garanti d'une clé dans l'Android Keystore (jamais logiciel). */
enum class NiveauMaterielCle(val valeurProtocole: String, val libelle: String) {
    STRONGBOX("strongbox", "StrongBox matériel"),
    TEE_MATERIEL("tee", "TEE matériel"),
}

/**
 * Gestion des clés ECDSA P-256 non exportables dans l'Android Keystore (StrongBox d'abord,
 * repli TEE matériel ; une clé logicielle est systématiquement refusée et effacée, A14).
 *
 * - Clé TLS (`<identite>-tls`) : mTLS vers la passerelle (`DIGEST_NONE` + `DIGEST_SHA256`, sans
 *   authentification par usage).
 * - Clé d'ordres (`<identite>-ordres`, générations `-2`, `-3`…) : authentification biométrique
 *   forte à chaque signature (`BIOMETRIC_STRONG`, invalidée si une biométrie est ajoutée).
 * - Suppression ciblée via [supprimerClesZone] ou globale via [supprimerToutesLesCles].
 */
class KeystoreManager {

    class CleMaterielleRequiseException(message: String, cause: Throwable? = null) : IllegalStateException(message, cause)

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

    fun ensureKey(
        identiteMachine: String,
        alias: String,
        attestationChallenge: ByteArray? = null,
        cleCertifieeEnService: Boolean = certificateChain(alias).size >= 2,
    ): NiveauMaterielCle {
        if (exists(alias)) {
            if (cleCertifieeEnService) {
                return niveauMateriel(alias)
            }
            // A27 : clé sans certificat accepté = supprimée et refaite avec le défi reçu.
            keyStore.deleteEntry(alias)
        }
        val estTls = alias == KeyAliases.tlsAlias(identiteMachine)
        val estOrdres = KeyAliases.isOrdres(identiteMachine, alias)
        require(estTls || estOrdres) { "alias inconnu pour $identiteMachine : $alias" }

        fun buildSpec(strongBox: Boolean): KeyGenParameterSpec {
            val builder = KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_SIGN or KeyProperties.PURPOSE_VERIFY)
                .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
                .setIsStrongBoxBacked(strongBox)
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
            return builder.build()
        }

        val kpg = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, PROVIDER)
        try {
            kpg.initialize(buildSpec(strongBox = true))
            kpg.generateKeyPair()
        } catch (e: Exception) {
            if (e is StrongBoxUnavailableException || e is ProviderException) {
                if (exists(alias)) keyStore.deleteEntry(alias)
                try {
                    kpg.initialize(buildSpec(strongBox = false))
                    kpg.generateKeyPair()
                } catch (teeErr: Exception) {
                    if (exists(alias)) keyStore.deleteEntry(alias)
                    throw CleMaterielleRequiseException(
                        "Ni StrongBox ni TEE matériel disponible pour $alias",
                        teeErr,
                    )
                }
            } else {
                throw e
            }
        }
        return try {
            niveauMateriel(alias)
        } catch (e: CleMaterielleRequiseException) {
            if (exists(alias)) keyStore.deleteEntry(alias)
            throw e
        }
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

    fun niveauMateriel(alias: String): NiveauMaterielCle = when (keyInfo(alias).securityLevel) {
        KeyProperties.SECURITY_LEVEL_STRONGBOX -> NiveauMaterielCle.STRONGBOX
        KeyProperties.SECURITY_LEVEL_TRUSTED_ENVIRONMENT -> NiveauMaterielCle.TEE_MATERIEL
        else -> throw CleMaterielleRequiseException("clé logicielle ou niveau matériel non garanti refusé pour $alias")
    }

    fun isStrongBox(alias: String): Boolean = niveauMateriel(alias) == NiveauMaterielCle.STRONGBOX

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

    /** Efface toutes les clés de l'application dans l'Android Keystore (y compris si la zone est illisible, A20). */
    fun supprimerToutesLesCles() {
        for (alias in keyStore.aliases().toList()) {
            keyStore.deleteEntry(alias)
        }
    }
}
