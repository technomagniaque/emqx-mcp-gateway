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

/** Petite AC de test ECDSA P-256 neutre (aucun RSA). */
class TestPki(
    name: String = "Zone Test CA",
    val organisation: String = "Zone Test",
) {

    class Issued(val keyPair: KeyPair, val certificate: X509Certificate)

    val caKeys: KeyPair = ecKeyPair()
    val caCert: X509Certificate = build(X500Name("CN=$name, O=$organisation"), caKeys, X500Name("CN=$name, O=$organisation"), caKeys.private) {
        addExtension(Extension.basicConstraints, true, BasicConstraints(true))
        addExtension(Extension.keyUsage, true, KeyUsage(KeyUsage.keyCertSign or KeyUsage.cRLSign))
    }

    fun server(dns: String): Issued {
        val kp = ecKeyPair()
        val cert = build(X500Name("CN=$dns, O=$organisation"), kp, X500Name.getInstance(caCert.subjectX500Principal.encoded), caKeys.private) {
            addExtension(Extension.basicConstraints, true, BasicConstraints(false))
            addExtension(Extension.extendedKeyUsage, false, ExtendedKeyUsage(KeyPurposeId.id_kp_serverAuth))
            addExtension(Extension.subjectAlternativeName, false, GeneralNames(GeneralName(GeneralName.dNSName, dns)))
        }
        return Issued(kp, cert)
    }

    fun client(cn: String): Issued {
        val kp = ecKeyPair()
        val cert = build(X500Name("CN=$cn, O=$organisation"), kp, X500Name.getInstance(caCert.subjectX500Principal.encoded), caKeys.private) {
            addExtension(Extension.basicConstraints, true, BasicConstraints(false))
            addExtension(Extension.extendedKeyUsage, false, ExtendedKeyUsage(KeyPurposeId.id_kp_clientAuth))
        }
        return Issued(kp, cert)
    }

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

        /** Construit le JSON `confiance` réduit à une zone avec une AC hors ligne distincte de l'AC des appareils. */
        fun confianceJsonPourTest(
            organisation: String,
            zone: String,
            controleur: String,
            criticite: String,
            caAppareils: X509Certificate,
            caHorsLigne: X509Certificate = TestPki("CA Hors Ligne $organisation", organisation).caCert,
            revoques: List<String> = emptyList(),
        ): String {
            val pemHl = ca.technomagniaque.agentbus.crypto.CertificateChainValidator.toPem(listOf(caHorsLigne))
            val pemApp = ca.technomagniaque.agentbus.crypto.CertificateChainValidator.toPem(listOf(caAppareils))
            return ca.technomagniaque.agentbus.bus.CanonicalJson.compact(
                linkedMapOf(
                    "v" to 1,
                    "organisations" to linkedMapOf(
                        organisation to linkedMapOf(
                            "ac_pem" to pemHl,
                            "ac_appareils_pem" to pemApp,
                            "revoquee" to false,
                        )
                    ),
                    "zones" to linkedMapOf(
                        zone to linkedMapOf(
                            "organisations" to listOf(organisation),
                            "criticite" to criticite,
                            "controleurs" to linkedMapOf(organisation to controleur),
                        )
                    ),
                    "certificats_revoques" to revoques,
                )
            )
        }

        /** Construit `(confianceJson, sceauB64)` scellés en v2 avec `K2` pour un faux serveur d'ouverture. */
        fun confianceScelleePourTest(
            codeInvitation: String,
            organisation: String,
            zone: String,
            controleur: String,
            criticite: String,
            caAppareils: X509Certificate,
            caHorsLigne: X509Certificate = TestPki("CA Hors Ligne $organisation", organisation).caCert,
            controleurGroupe: String? = null,
        ): Pair<String, String> {
            val conf = confianceJsonPourTest(organisation, zone, controleur, criticite, caAppareils, caHorsLigne)
            val cleTemoin = ca.technomagniaque.agentbus.provisionnement.InvitationCrypto.deriverCleTemoin(codeInvitation)
            val sceau = try {
                java.util.Base64.getEncoder().encodeToString(
                    ca.technomagniaque.agentbus.provisionnement.InvitationCrypto.sceauConfiance(
                        cleTemoin, organisation, controleurGroupe, conf,
                    )
                )
            } finally {
                cleTemoin.fill(0)
            }
            return conf to sceau
        }
    }
}
