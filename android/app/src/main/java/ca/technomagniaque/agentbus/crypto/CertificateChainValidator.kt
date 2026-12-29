package ca.technomagniaque.agentbus.crypto

import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.asn1.x500.style.BCStyle
import java.io.ByteArrayInputStream
import java.net.InetAddress
import java.security.MessageDigest
import java.security.PublicKey
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.security.interfaces.ECPublicKey
import java.util.Base64
import java.util.Date

/**
 * Vérifie un certificat client émis par l'AC d'une zone avant son association à une clé du Keystore,
 * ainsi que l'AC elle-même et l'identité TLS d'une passerelle d'inscription.
 * Logique pure, testable sur la JVM.
 */
object CertificateChainValidator {

    const val OID_CLIENT_AUTH = "1.3.6.1.5.5.7.3.2"
    const val OID_SERVER_AUTH = "1.3.6.1.5.5.7.3.1"
    private const val PEM_BEGIN = "-----BEGIN CERTIFICATE-----"
    private val HEX64_RE = Regex("^[0-9a-f]{64}$")

    class InvalidCertificateException(message: String) : IllegalArgumentException(message)

    fun sha256Certificat(cert: X509Certificate): String =
        MessageDigest.getInstance("SHA-256").digest(cert.encoded)
            .joinToString("") { "%02x".format(it) }

    fun empreinteCorrespond(cert: X509Certificate, attendueHex: String): Boolean {
        val norm = attendueHex.trim().lowercase()
        if (!HEX64_RE.matches(norm)) return false
        val reelle = MessageDigest.getInstance("SHA-256").digest(cert.encoded)
        val attendue = ByteArray(32) { i -> norm.substring(2 * i, 2 * i + 2).toInt(16).toByte() }
        return MessageDigest.isEqual(reelle, attendue)
    }

    fun parsePem(pem: ByteArray): X509Certificate {
        val text = pem.toString(Charsets.US_ASCII)
        val count = Regex(Regex.escape(PEM_BEGIN)).findAll(text).count()
        if (count != 1) throw InvalidCertificateException("un seul certificat PEM attendu, trouvé : $count")
        return CertificateFactory.getInstance("X.509")
            .generateCertificate(ByteArrayInputStream(pem)) as X509Certificate
    }

    fun controlerAc(ca: X509Certificate, now: Date = Date()) {
        if (ca.basicConstraints < 0) throw InvalidCertificateException("le certificat reçu n'est pas une autorité")
        val pub = ca.publicKey as? ECPublicKey
            ?: throw InvalidCertificateException("l'AC doit porter une clé ECDSA (P-256 ou P-384, jamais RSA)")
        val bits = pub.params.curve.field.fieldSize
        if (bits != 256 && bits != 384) {
            throw InvalidCertificateException("courbe d'AC non autorisée : $bits bits (P-256 ou P-384 attendu)")
        }
        try {
            ca.checkValidity(now)
        } catch (e: Exception) {
            throw InvalidCertificateException("AC hors de sa période de validité : ${e.message}")
        }
    }

    /** Extrait l'unique valeur `OU` d'un certificat (refuse absence ou doublon, `groupe_invalide`). */
    fun lireOuUnique(cert: X509Certificate): String {
        val subject = X500Name.getInstance(cert.subjectX500Principal.encoded)
        val ous = subject.getRDNs(BCStyle.OU).flatMap { rdn ->
            rdn.typesAndValues.filter { it.type == BCStyle.OU }.mapNotNull { it.value?.toString()?.trim() }
        }.filter { it.isNotEmpty() }
        if (ous.size != 1) {
            throw InvalidCertificateException("une seule valeur OU attendue dans le certificat, trouvé : ${ous.size}")
        }
        return ous.first()
    }

    fun lireCn(cert: X509Certificate): String? {
        val subject = X500Name.getInstance(cert.subjectX500Principal.encoded)
        return subject.getRDNs(BCStyle.CN).firstOrNull()?.first?.value?.toString()
    }

    /** Vérifie que [certServeur] est émis directement par [ca], valide à [now] et correspond à [hote]. */
    fun verifierServeurTlsParAc(
        certServeur: X509Certificate,
        ca: X509Certificate,
        hote: String,
        now: Date = Date(),
    ) {
        try {
            certServeur.verify(ca.publicKey)
        } catch (e: Exception) {
            throw InvalidCertificateException("le certificat TLS du serveur n'a pas été émis par l'AC reçue : ${e.message}")
        }
        if (certServeur.issuerX500Principal != ca.subjectX500Principal) {
            throw InvalidCertificateException("émetteur TLS différent de l'AC : ${certServeur.issuerX500Principal.name}")
        }
        if (certServeur.basicConstraints != -1) {
            throw InvalidCertificateException("le certificat TLS du serveur est une AC")
        }
        try {
            certServeur.checkValidity(now)
        } catch (e: Exception) {
            throw InvalidCertificateException("certificat TLS du serveur expiré ou pas encore valide : ${e.message}")
        }
        val eku = certServeur.extendedKeyUsage ?: emptyList()
        if (OID_SERVER_AUTH !in eku) {
            throw InvalidCertificateException("usage serverAuth absent du certificat TLS ($eku)")
        }
        verifierSanHote(certServeur, hote)
    }

    fun verifierSanHote(cert: X509Certificate, hote: String) {
        val nu = hote.trim().removePrefix("[").removeSuffix("]")
        val altNames = cert.subjectAlternativeNames ?: throw InvalidCertificateException("SAN absent du certificat TLS")
        val estIp = runCatching { InetAddress.getByName(nu) }.getOrNull()
            ?.takeIf { Regex("^[0-9.]+$|^[0-9a-fA-F:]+$").matches(nu) }
        val correspond = altNames.any { entry ->
            val type = (entry[0] as? Int) ?: return@any false
            val valeur = entry[1]?.toString() ?: return@any false
            when {
                estIp != null && type == 7 -> runCatching { InetAddress.getByName(valeur) }.getOrNull()?.address
                    ?.contentEquals(estIp.address) == true
                estIp == null && type == 2 -> valeur.equals(nu, ignoreCase = true)
                else -> false
            }
        }
        if (!correspond) {
            throw InvalidCertificateException("le certificat TLS du serveur ne correspond pas à l'hôte '$hote'")
        }
    }

    fun toPem(chain: List<X509Certificate>): String = buildString {
        val enc = Base64.getMimeEncoder(64, "\n".toByteArray())
        for (c in chain) {
            append("-----BEGIN CERTIFICATE-----\n")
            append(enc.encodeToString(c.encoded))
            append("\n-----END CERTIFICATE-----\n")
        }
    }

    /** Valide [leaf] contre la première autorité de [autorites] qui correspond à son émetteur (A62). */
    fun validateParmiAutorites(
        alias: String,
        leaf: X509Certificate,
        autorites: List<X509Certificate>,
        keystorePublicKey: PublicKey,
        now: Date = Date(),
        commonName: String = alias,
        organisationAttendue: String? = null,
    ): Array<X509Certificate> {
        val candidates = autorites.filter { it.subjectX500Principal == leaf.issuerX500Principal }
        if (candidates.isEmpty()) {
            throw InvalidCertificateException("émetteur inconnu des AC d'appareils : ${leaf.issuerX500Principal.name}")
        }
        var derniereErreur: Exception? = null
        for (ac in candidates) {
            try {
                return validate(alias, leaf, ac, keystorePublicKey, now, commonName, organisationAttendue)
            } catch (e: InvalidCertificateException) {
                derniereErreur = e
            }
        }
        throw derniereErreur ?: InvalidCertificateException("aucune AC d'appareils ne valide $alias")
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
