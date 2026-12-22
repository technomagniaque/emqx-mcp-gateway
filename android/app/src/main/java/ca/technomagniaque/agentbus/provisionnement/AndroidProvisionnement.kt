package ca.technomagniaque.agentbus.provisionnement

import ca.technomagniaque.agentbus.crypto.CertificateChainValidator
import ca.technomagniaque.agentbus.crypto.KeyAliases
import ca.technomagniaque.agentbus.crypto.KeystoreManager
import ca.technomagniaque.agentbus.crypto.NiveauMaterielCle
import ca.technomagniaque.agentbus.crypto.Pkcs10CsrBuilder
import java.security.PublicKey
import java.security.Signature
import java.security.cert.X509Certificate

/** Adaptateur Android Keystore neutre pour [FournisseurClesInscription] (sans `adb`). */
class AndroidFournisseurCles(
    override val identiteMachine: String,
    private val km: KeystoreManager = KeystoreManager(),
    private val signaturesBiometriques: Map<String, Signature> = emptyMap(),
) : FournisseurClesInscription {

    class AuthentificationBiometriqueRequiseException(alias: String) :
        IllegalStateException("empreinte forte requise pour signer la CSR de $alias")

    override fun existe(alias: String): Boolean = km.exists(alias)
    override fun estInvalidee(alias: String): Boolean = km.estInvalidee(alias)
    override fun aliasOrdresCourant(): String = km.ordresAlias(identiteMachine)
    override fun prochaineGenerationOrdres(): String = km.prochaineGenerationOrdres(identiteMachine)
    override fun assurerCleMaterielle(alias: String, defi: ByteArray): NiveauMaterielCle =
        km.ensureKey(identiteMachine, alias, defi)
    override fun niveauMateriel(alias: String): NiveauMaterielCle? =
        if (!km.exists(alias)) null else runCatching { km.niveauMateriel(alias) }.getOrNull()

    override fun construireCsrPem(alias: String): String {
        val sig = if (KeyAliases.isOrdres(identiteMachine, alias)) {
            signaturesBiometriques[alias] ?: throw AuthentificationBiometriqueRequiseException(alias)
        } else {
            km.signature(alias)
        }
        val der = Pkcs10CsrBuilder.buildDer(KeyAliases.commonName(identiteMachine, alias), km.publicKey(alias), sig)
        return Pkcs10CsrBuilder.toPem(der)
    }

    override fun chaineAttestationPem(alias: String): String =
        CertificateChainValidator.toPem(km.certificateChain(alias))

    override fun clePublique(alias: String): PublicKey = km.publicKey(alias)

    override fun certificatActuel(alias: String): X509Certificate? =
        km.certificateChain(alias).firstOrNull()

    override fun estCertifiee(alias: String, ca: X509Certificate): Boolean {
        val chain = km.certificateChain(alias)
        return chain.size >= 2 && chain[0].issuerX500Principal == ca.subjectX500Principal
    }

    override fun importerChaine(alias: String, chaine: Array<X509Certificate>) =
        km.importerChaine(alias, chaine)
}
