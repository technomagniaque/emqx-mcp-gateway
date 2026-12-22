package ca.technomagniaque.agentbus.crypto

import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.asn1.x500.style.BCStyle
import java.io.ByteArrayInputStream
import java.security.PublicKey
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.util.Base64
import java.util.Date

/**
 * Vérifie un certificat client émis par l'AC d'une zone avant son association à une clé du Keystore.
 * Logique pure, testable sur la JVM.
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

    fun toPem(chain: List<X509Certificate>): String = buildString {
        val enc = Base64.getMimeEncoder(64, "\n".toByteArray())
        for (c in chain) {
            append("-----BEGIN CERTIFICATE-----\n")
            append(enc.encodeToString(c.encoded))
            append("\n-----END CERTIFICATE-----\n")
        }
    }

    /** Renvoie la chaîne `[feuille, ca]` prête pour l'import dans le Keystore. */
    fun validate(
        alias: String,
        leaf: X509Certificate,
        ca: X509Certificate,
        keystorePublicKey: PublicKey,
        now: Date = Date(),
        commonName: String = alias,
        organisationAttendue: String? = null,
    ): Array<X509Certificate> {
        try {
            leaf.verify(ca.publicKey)
        } catch (e: Exception) {
            throw InvalidCertificateException("certificat de $alias non signé par l'AC de la zone : ${e.message}")
        }
        if (leaf.issuerX500Principal != ca.subjectX500Principal) {
            throw InvalidCertificateException("émetteur inattendu : ${leaf.issuerX500Principal.name}")
        }
        try {
            leaf.checkValidity(now)
        } catch (e: Exception) {
            throw InvalidCertificateException("certificat de $alias hors de sa période de validité : ${e.message}")
        }
        val subject = X500Name.getInstance(leaf.subjectX500Principal.encoded)
        val cn = subject.getRDNs(BCStyle.CN).firstOrNull()?.first?.value?.toString()
        if (cn != commonName) {
            throw InvalidCertificateException("sujet ${leaf.subjectX500Principal.name} : CN=$cn ≠ $commonName")
        }
        if (organisationAttendue != null) {
            val org = subject.getRDNs(BCStyle.O).firstOrNull()?.first?.value?.toString()
            if (org != organisationAttendue) {
                throw InvalidCertificateException("sujet ${leaf.subjectX500Principal.name} : O=$org ≠ $organisationAttendue")
            }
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
