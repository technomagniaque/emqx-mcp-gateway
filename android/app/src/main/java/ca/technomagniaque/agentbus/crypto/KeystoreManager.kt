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
 * Noms des clés et nom commun (CN) de leur certificat. Logique pure, testable sur la JVM.
 *
 * Option A′ (décision du coordinateur, 2026-12-09) : la clé de transport de la phase 1
 * `agent-pixel11pro` n'autorise que SHA-256 et la pile TLS signe en `NONEwithECDSA` ; elle est
 * **gardée mais plus utilisée** (jamais supprimée). La nouvelle clé de transport est
 * [TLS] `agent-pixel11pro-tls`, dont le certificat garde le CN du compte du bus `agent-pixel11pro`.
 */
object KeyAliases {
    const val TRANSPORT_PHASE1 = "agent-pixel11pro"
    const val TLS = "agent-pixel11pro-tls"
    const val ORDRES = "agent-pixel11pro-ordres"

    /** Compte EMQX et CN du certificat client TLS. */
    const val BUS_ACCOUNT = "agent-pixel11pro"

    /**
     * Générations de la clé d'ordres : `agent-pixel11pro-ordres` (1), puis `agent-pixel11pro-ordres-2`, `-3`…
     * Une nouvelle génération est créée quand l'ajout d'une empreinte ou d'un visage a invalidé la précédente
     * (`setInvalidatedByBiometricEnrollment`) ; l'ancienne n'est jamais effacée. Toutes gardent le CN
     * `agent-pixel11pro-ordres` (celui que les hubs reconnaissent comme preuve d'Étienne).
     */
    fun ordresGeneration(n: Int): String = if (n <= 1) ORDRES else "$ORDRES-$n"

    /** Numéro de génération si [alias] est une clé d'ordres, sinon `null`. */
    fun generationOrdres(alias: String): Int? = when {
        alias == ORDRES -> 1
        alias.startsWith("$ORDRES-") -> alias.removePrefix("$ORDRES-").toIntOrNull()?.takeIf { it >= 2 }
        else -> null
    }

    fun isOrdres(alias: String): Boolean = generationOrdres(alias) != null

    /** CN du certificat de [alias] (sujet exact `CN=<cn>, O=Homelab`). */
    fun commonName(alias: String): String = when {
        alias == TLS -> BUS_ACCOUNT
        alias == TRANSPORT_PHASE1 -> alias
        isOrdres(alias) -> ORDRES
        else -> throw IllegalArgumentException("alias inconnu : $alias")
    }
}

/**
 * Les clés ECDSA P-256 du Pixel, dans l'Android Keystore, **StrongBox exigé**, non exportables.
 *
 * - [ALIAS_TLS] `agent-pixel11pro-tls` : client mTLS vers 8883, sans authentification par usage,
 *   `DIGEST_NONE` + `DIGEST_SHA256` (le CertificateVerify de TLS 1.3 est signé en `NONEwithECDSA`).
 * - [ALIAS_ORDRES] `agent-pixel11pro-ordres` : signature des ordres d'Étienne (phase 3),
 *   authentification **biométrique forte à chaque usage** (délai 0, `BIOMETRIC_STRONG`). Inchangée.
 * - [ALIAS_TRANSPORT] `agent-pixel11pro` (phase 1) : conservée telle quelle, plus utilisée, plus créée.
 *
 * Seules les CSR sortent (dossier lisible par `adb pull`) ; aucune clé privée ne quitte le Keystore.
 * Aucune méthode de cette classe ne supprime de clé.
 */
class KeystoreManager {

    class StrongBoxRequiredException(message: String, cause: Throwable? = null) : IllegalStateException(message, cause)

    companion object {
        const val ALIAS_TRANSPORT = KeyAliases.TRANSPORT_PHASE1
        const val ALIAS_TLS = KeyAliases.TLS
        const val ALIAS_ORDRES = KeyAliases.ORDRES
        private const val PROVIDER = "AndroidKeyStore"
    }

    private val keyStore: KeyStore = KeyStore.getInstance(PROVIDER).apply { load(null) }

    fun exists(alias: String): Boolean = keyStore.containsAlias(alias)

    private fun aliasesOrdresPossibles(alias: String): Set<String> =
        if (KeyAliases.isOrdres(alias)) setOf(alias) else emptySet()

    /** Clés d'ordres présentes, de la plus ancienne à la plus récente génération. */
    fun ordresPresentes(): List<String> =
        keyStore.aliases().toList().filter { KeyAliases.isOrdres(it) }.sortedBy { KeyAliases.generationOrdres(it) }

    /** Clé d'ordres **courante** : la génération la plus récente présente (ou la 1re si aucune). */
    fun ordresAlias(): String = ordresPresentes().lastOrNull() ?: KeyAliases.ORDRES

    /** Alias de la génération suivante (rotation après ajout d'une biométrie). */
    fun prochaineGenerationOrdres(): String =
        KeyAliases.ordresGeneration((KeyAliases.generationOrdres(ordresAlias()) ?: 1) + 1)

    /**
     * Vrai si [alias] a été invalidée pour toujours (empreinte ou visage ajouté ou retiré depuis sa création).
     * `initSign` le révèle sans biométrie : la signature elle-même n'a pas lieu.
     */
    fun estInvalidee(alias: String): Boolean = try {
        Signature.getInstance("SHA256withECDSA").initSign(privateKey(alias))
        false
    } catch (e: android.security.keystore.KeyPermanentlyInvalidatedException) {
        true
    }

    /**
     * Crée la clé si elle n'existe pas ; échoue explicitement si le Pixel n'a pas de StrongBox.
     *
     * Avec [attestationChallenge] (défi émis par `homelab-ca android-challenge` sur le CT 100), le Keystore
     * attache à la clé une **chaîne d'attestation** jusqu'à une racine Google ([certificateChain]) : elle
     * prouve au CT 100 que la clé est dans StrongBox avec ses règles d'usage, sans CSR ni biométrie.
     */
    fun ensureKey(alias: String, attestationChallenge: ByteArray? = null) {
        if (exists(alias)) return
        val builder = KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_SIGN or KeyProperties.PURPOSE_VERIFY)
            .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
            .setIsStrongBoxBacked(true)
        if (attestationChallenge != null) builder.setAttestationChallenge(attestationChallenge)
        when (alias) {
            // DIGEST_NONE : accepté par le StrongBox du Pixel 11 Pro (diagnostic du 2026-12-09).
            ALIAS_TLS -> builder
                .setDigests(KeyProperties.DIGEST_NONE, KeyProperties.DIGEST_SHA256)
                .setUserAuthenticationRequired(false)
            in aliasesOrdresPossibles(alias) -> builder
                .setDigests(KeyProperties.DIGEST_SHA256)
                .setUserAuthenticationRequired(true)
                .setUserAuthenticationParameters(0, KeyProperties.AUTH_BIOMETRIC_STRONG)
                .setInvalidatedByBiometricEnrollment(true)
            ALIAS_TRANSPORT -> throw IllegalArgumentException(
                "$alias (phase 1) n'est plus créée : la clé de transport est $ALIAS_TLS (option A′)"
            )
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

    /** Chaîne de certificats de [alias] : chaîne d'attestation, ou `[certificat, homelab-ca]` une fois importé. */
    fun certificateChain(alias: String): List<java.security.cert.X509Certificate> =
        keyStore.getCertificateChain(alias)?.map { it as java.security.cert.X509Certificate } ?: emptyList()

    /** Propriétés matérielles de la clé (StrongBox, authentification…), lues dans le Keystore. */
    fun keyInfo(alias: String): KeyInfo {
        val key = privateKey(alias)
        return KeyFactory.getInstance(key.algorithm, PROVIDER).getKeySpec(key, KeyInfo::class.java)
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

    /**
     * Écrit la CSR PEM de [alias] dans [dir] (`<alias>.csr`) avec une [signature] déjà autorisée.
     * Sujet `CN=<KeyAliases.commonName(alias)>, O=Homelab` (pour la clé TLS : `CN=agent-pixel11pro`).
     */
    fun writeCsr(alias: String, signature: Signature, dir: File): File {
        val der = Pkcs10CsrBuilder.buildDer(KeyAliases.commonName(alias), publicKey(alias), signature)
        dir.mkdirs()
        return File(dir, "$alias.csr").apply { writeText(Pkcs10CsrBuilder.toPem(der)) }
    }

    /** Identité TLS client adossée au Keystore (aucune copie de la clé privée). */
    fun tlsIdentity(): ca.technomagniaque.agentbus.tls.ClientIdentity {
        check(exists(ALIAS_TLS)) { "clé $ALIAS_TLS absente" }
        return ca.technomagniaque.agentbus.tls.ClientIdentity(
            alias = ALIAS_TLS,
            privateKey = { privateKey(ALIAS_TLS) },
            chain = {
                keyStore.getCertificateChain(ALIAS_TLS)
                    ?.map { it as java.security.cert.X509Certificate }?.toTypedArray()
                    ?: throw IllegalStateException("chaîne de $ALIAS_TLS absente")
            },
        )
    }

    fun describe(alias: String): String =
        if (!exists(alias)) "$alias : absente"
        else "$alias : présente, StrongBox=${isStrongBox(alias)}"
}
