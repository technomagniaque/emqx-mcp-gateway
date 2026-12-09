package ca.technomagniaque.agentbus.tls

import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.asn1.x509.BasicConstraints
import org.bouncycastle.asn1.x509.ExtendedKeyUsage
import org.bouncycastle.asn1.x509.Extension
import org.bouncycastle.asn1.x509.GeneralName
import org.bouncycastle.asn1.x509.GeneralNames
import org.bouncycastle.asn1.x509.KeyPurposeId
import org.bouncycastle.asn1.x509.KeyUsage
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder
import java.math.BigInteger
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.PrivateKey
import java.security.SecureRandom
import java.security.cert.X509Certificate
import java.security.spec.ECGenParameterSpec
import java.util.Date

/** Petite AC de test ECDSA P-256 (aucun RSA), à l'image de `homelab-ca`. */
class TestPki(name: String = "Homelab Test CA") {

    class Issued(val keyPair: KeyPair, val certificate: X509Certificate)

    val caKeys: KeyPair = ecKeyPair()
    val caCert: X509Certificate = build(X500Name("CN=$name, O=Homelab"), caKeys, X500Name("CN=$name, O=Homelab"), caKeys.private) {
        addExtension(Extension.basicConstraints, true, BasicConstraints(true))
        addExtension(Extension.keyUsage, true, KeyUsage(KeyUsage.keyCertSign or KeyUsage.cRLSign))
    }

    /** Certificat serveur (SAN DNS) comme celui d'EMQX. */
    fun server(dns: String): Issued {
        val kp = ecKeyPair()
        val cert = build(X500Name("CN=$dns, O=Homelab"), kp, X500Name.getInstance(caCert.subjectX500Principal.encoded), caKeys.private) {
            addExtension(Extension.basicConstraints, true, BasicConstraints(false))
            addExtension(Extension.extendedKeyUsage, false, ExtendedKeyUsage(KeyPurposeId.id_kp_serverAuth))
            addExtension(Extension.subjectAlternativeName, false, GeneralNames(GeneralName(GeneralName.dNSName, dns)))
        }
        return Issued(kp, cert)
    }

    /** Certificat client comme ceux de `homelab-ca sign-csr --usage client`. */
    fun client(cn: String): Issued {
        val kp = ecKeyPair()
        val cert = build(X500Name("CN=$cn, O=Homelab"), kp, X500Name.getInstance(caCert.subjectX500Principal.encoded), caKeys.private) {
            addExtension(Extension.basicConstraints, true, BasicConstraints(false))
            addExtension(Extension.extendedKeyUsage, false, ExtendedKeyUsage(KeyPurposeId.id_kp_clientAuth))
        }
        return Issued(kp, cert)
    }

    /** Magasin PKCS#12 en mémoire (serveur de test). */
    fun keyStore(issued: Issued, password: CharArray): KeyStore = KeyStore.getInstance("PKCS12").apply {
        load(null, null)
        setKeyEntry("server", issued.keyPair.private, password, arrayOf(issued.certificate, caCert))
    }

    fun trustStore(): KeyStore = KeyStore.getInstance("PKCS12").apply {
        load(null, null)
        setCertificateEntry("ca", caCert)
    }

    private fun build(
        subject: X500Name,
        subjectKeys: KeyPair,
        issuer: X500Name,
        issuerKey: PrivateKey,
        extensions: JcaX509v3CertificateBuilder.() -> Unit,
    ): X509Certificate {
        val now = System.currentTimeMillis()
        val builder = JcaX509v3CertificateBuilder(
            issuer, BigInteger(64, SecureRandom()), Date(now - 60_000), Date(now + 86_400_000L), subject, subjectKeys.public,
        ).apply(extensions)
        val signer = JcaContentSignerBuilder("SHA256withECDSA").build(issuerKey)
        return JcaX509CertificateConverter().getCertificate(builder.build(signer))
    }

    companion object {
        fun ecKeyPair(): KeyPair =
            KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec("secp256r1")) }.generateKeyPair()
    }
}
