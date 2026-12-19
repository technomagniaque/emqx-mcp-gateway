package ca.technomagniaque.agentbus.provisionnement

import android.content.Context
import ca.technomagniaque.agentbus.crypto.EnrolementFormat
import ca.technomagniaque.agentbus.crypto.KeyAliases
import ca.technomagniaque.agentbus.crypto.KeystoreManager
import ca.technomagniaque.agentbus.crypto.Pkcs10CsrBuilder
import java.security.KeyStore
import java.security.PrivateKey
import java.security.PublicKey
import java.security.Signature
import java.security.cert.X509Certificate
import java.time.Instant

/**
 * Stockage local des métadonnées non secrètes d'inscription (adresse du service, empreinte AC
 * épinglée, expiration du QR, dernier état). Le code à usage unique n'est **jamais** persisté.
 */
class ProvisionnementStore(context: Context) {

    companion object {
        private const val PREFS = "agentbus-provisionnement"
        private const val KEY_SERVICE_URL = "service_url"
        private const val KEY_CA_SHA256 = "ca_sha256"
        private const val KEY_QR_EXPIRE = "qr_expire"
        private const val KEY_LAST_STATUS = "last_status"
    }

    private val prefs = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)

    fun enregistrerMetadonneesQr(qr: QrInscription) {
        check(
            prefs.edit()
                .putString(KEY_SERVICE_URL, qr.serviceUrl)
                .putString(KEY_CA_SHA256, qr.caSha256)
                .putString(KEY_QR_EXPIRE, qr.expire.toString())
                .putString(KEY_LAST_STATUS, "QR v${qr.version} validé (code masqué, non persisté ; protocole réseau en attente de l'étape C)")
                .commit()
        ) { "enregistrement des métadonnées d'inscription impossible" }
    }

    fun serviceUrl(): String? = prefs.getString(KEY_SERVICE_URL, null)
    fun caSha256Epinglee(): String? = prefs.getString(KEY_CA_SHA256, null)
    fun qrExpire(): Instant? = prefs.getString(KEY_QR_EXPIRE, null)?.let { runCatching { Instant.parse(it) }.getOrNull() }
    fun dernierStatut(): String? = prefs.getString(KEY_LAST_STATUS, null)
}

/**
 * Adaptateur Android Keystore pour [FournisseurClesInscription] (E3, sans `adb`).
 *
 * Les clés d'ordres exigent `BIOMETRIC_STRONG` : si aucune [Signature] pré-autorisée par
 * `BiometricPrompt.CryptoObject` n'est fournie dans [signaturesBiometriques], [construireCsrPem]
 * lève explicitement [AuthentificationBiometriqueRequiseException].
 */
class AndroidFournisseurCles(
    private val km: KeystoreManager = KeystoreManager(),
    private val signaturesBiometriques: Map<String, Signature> = emptyMap(),
) : FournisseurClesInscription {

    class AuthentificationBiometriqueRequiseException(alias: String) :
        IllegalStateException("empreinte forte requise pour signer la CSR de $alias")

    private val keyStore: KeyStore = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }

    override fun existe(alias: String): Boolean = km.exists(alias)
    override fun estInvalidee(alias: String): Boolean = km.estInvalidee(alias)
    override fun aliasOrdresCourant(): String = km.ordresAlias()
    override fun prochaineGenerationOrdres(): String = km.prochaineGenerationOrdres()
    override fun assurerCleStrongBox(alias: String, defi: ByteArray) = km.ensureKey(alias, defi)
    override fun estStrongBox(alias: String): Boolean = km.isStrongBox(alias)

    override fun construireCsrPem(alias: String): String {
        val sig = if (KeyAliases.isOrdres(alias)) {
            signaturesBiometriques[alias] ?: throw AuthentificationBiometriqueRequiseException(alias)
        } else {
            km.signature(alias)
        }
        val der = Pkcs10CsrBuilder.buildDer(KeyAliases.commonName(alias), km.publicKey(alias), sig)
        return Pkcs10CsrBuilder.toPem(der)
    }

    override fun chaineAttestationPem(alias: String): String =
        EnrolementFormat.toPem(km.certificateChain(alias))

    override fun clePublique(alias: String): PublicKey = km.publicKey(alias)

    override fun certificatActuel(alias: String): X509Certificate? =
        km.certificateChain(alias).firstOrNull()

    override fun estCertifiee(alias: String, ca: X509Certificate): Boolean {
        val chain = km.certificateChain(alias)
        return chain.size >= 2 && chain[0].issuerX500Principal == ca.subjectX500Principal
    }

    override fun importerChaine(alias: String, chaine: Array<X509Certificate>) {
        val key = keyStore.getKey(alias, null) as? PrivateKey
            ?: throw IllegalStateException("clé $alias absente du Keystore")
        keyStore.setKeyEntry(alias, key, null, chaine)
    }
}
