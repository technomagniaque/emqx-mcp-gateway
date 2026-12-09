package ca.technomagniaque.agentbus.crypto

import java.io.ByteArrayInputStream
import java.security.PublicKey
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.util.Date
import javax.security.auth.x500.X500Principal

/**
 * Vérifie un certificat signé par le CT 100 (`homelab-ca sign-csr … --usage client`) **avant** de
 * l'associer à une clé du Keystore (phase 2). Logique pure, testable sur la JVM.
 *
 * Contrôles : un seul certificat PEM, signature par `homelab-ca`, période de validité, sujet exact
 * `CN=<commonName>, O=Homelab` (par défaut le nom de la clé ; `agent-pixel11pro` pour `agent-pixel11pro-tls`), usage étendu `clientAuth`, pas d'AC, et surtout **clé publique identique**
 * à celle de la clé privée du Keystore (sinon le certificat ne correspond pas à la clé du téléphone).
 */
object CertificateChainValidator {

    const val OID_CLIENT_AUTH = "1.3.6.1.5.5.7.3.2"
    private const val PEM_BEGIN = "-----BEGIN CERTIFICATE-----"

    class InvalidCertificateException(message: String) : IllegalArgumentException(message)

    fun parsePem(pem: ByteArray): X509Certificate {
        val text = pem.toString(Charsets.US_ASCII)
        val count = Regex(Regex.escape(PEM_BEGIN)).findAll(text).count()
        if (count != 1) throw InvalidCertificateException("un seul certificat PEM attendu, trouvé : $count")
        return CertificateFactory.getInstance("X.509")
            .generateCertificate(ByteArrayInputStream(pem)) as X509Certificate
    }

    /** Renvoie la chaîne `[feuille, homelab-ca]` prête pour `KeyStore.setKeyEntry`. */
    fun validate(
        alias: String,
        leaf: X509Certificate,
        ca: X509Certificate,
        keystorePublicKey: PublicKey,
        now: Date = Date(),
        commonName: String = alias,
    ): Array<X509Certificate> {
        try {
            leaf.verify(ca.publicKey)
        } catch (e: Exception) {
            throw InvalidCertificateException("certificat de $alias non signé par homelab-ca : ${e.message}")
        }
        if (leaf.issuerX500Principal != ca.subjectX500Principal) {
            throw InvalidCertificateException("émetteur inattendu : ${leaf.issuerX500Principal.name}")
        }
        try {
            leaf.checkValidity(now)
        } catch (e: Exception) {
            throw InvalidCertificateException("certificat de $alias hors de sa période de validité : ${e.message}")
        }
        // Même ensemble d'attributs, quel que soit l'ordre DER (le CT 100 émet CN puis O).
        val accepted = setOf(X500Principal("CN=$commonName, O=Homelab"), X500Principal("O=Homelab, CN=$commonName"))
        if (leaf.subjectX500Principal !in accepted) {
            throw InvalidCertificateException("sujet ${leaf.subjectX500Principal.name} ≠ CN=$commonName, O=Homelab")
        }
        if (leaf.basicConstraints != -1) throw InvalidCertificateException("le certificat de $alias est une AC")
        val eku = leaf.extendedKeyUsage ?: emptyList()
        if (OID_CLIENT_AUTH !in eku) throw InvalidCertificateException("usage clientAuth absent ($eku)")
        if (!leaf.publicKey.encoded.contentEquals(keystorePublicKey.encoded)) {
            throw InvalidCertificateException("la clé publique du certificat ne correspond pas à la clé $alias du Keystore")
        }
        return arrayOf(leaf, ca)
    }
}
