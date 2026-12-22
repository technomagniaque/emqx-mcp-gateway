package ca.technomagniaque.agentbus.provisionnement

import ca.technomagniaque.agentbus.crypto.CertificateChainValidator
import ca.technomagniaque.agentbus.crypto.NiveauMaterielCle
import ca.technomagniaque.agentbus.tls.TestPki
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.asn1.x500.style.BCStyle
import org.bouncycastle.asn1.x509.BasicConstraints
import org.bouncycastle.asn1.x509.ExtendedKeyUsage
import org.bouncycastle.asn1.x509.Extension
import org.bouncycastle.asn1.x509.KeyPurposeId
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder
import org.bouncycastle.jce.provider.BouncyCastleProvider
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder
import org.bouncycastle.operator.jcajce.JcaContentVerifierProviderBuilder
import org.bouncycastle.pkcs.PKCS10CertificationRequest
import java.io.ByteArrayInputStream
import java.math.BigInteger
import java.security.PublicKey
import java.security.SecureRandom
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.time.Clock
import java.time.Duration
import java.time.Instant
import java.util.Base64
import java.util.Date

/**
 * FAUX service d'inscription en mémoire (tests JVM uniquement, jamais livré dans l'APK).
 *
 * Vérifie : code à usage unique non expiré et non consommé, défi anti-rejeu, chaîne d'attestation
 * présente, CSR PKCS#10 ECDSA signée et CN cohérent ; permet aussi l'injection de pannes hostiles.
 */
class FauxServiceInscription(
    val pki: TestPki = TestPki("Inscription Test CA", "Zone Test"),
    private val clock: Clock = Clock.systemUTC(),
    private val validiteCertificat: Duration = Duration.ofDays(30),
    private val validiteDefi: Duration = Duration.ofMinutes(5),
) : ServiceInscription {

    private data class CodeEtat(val expire: Instant, var utilise: Boolean = false)
    private data class DefiEtat(val codeHash: String, val expire: Instant, var utilise: Boolean = false)

    enum class PanneHostile {
        AUCUNE,
        MAUVAISE_AC,
        AC_NON_CA,
        CLE_PUBLIQUE_DIFFERENTE,
        MAUVAIS_CN,
        CERTIFICAT_EXPIRE,
        ATTESTATION_REFUSEE,
        ERREUR_RESEAU,
    }

    var panne: PanneHostile = PanneHostile.AUCUNE
    var exigerStrongBox: Boolean = false
    val niveauxRecus = linkedMapOf<String, NiveauMaterielCle>()
    var appelsDefi: Int = 0
        private set
    var appelsInscrire: Int = 0
        private set
    var appelsRenouveler: Int = 0
        private set

    private val codes = mutableMapOf<String, CodeEtat>()
    private val defis = mutableMapOf<String, DefiEtat>()
    private val random = SecureRandom()
    private val bcProvider = BouncyCastleProvider()
    private val autrePki = TestPki("AC Piratee Test")

    fun ajouterCode(code: String, expire: Instant) {
        codes[code] = CodeEtat(expire = expire)
    }

    override fun obtenirDefi(codeInscription: String): ResultatDefi {
        appelsDefi++
        if (panne == PanneHostile.ERREUR_RESEAU) {
            return ResultatDefi.ErreurReseau("connexion coupée (simulation)")
        }
        val err = verifierCode(codeInscription)
        if (err != null) return ResultatDefi.Refus(err.first, err.second)
        val defi = ByteArray(32).also { random.nextBytes(it) }
        val key = defi.toHex()
        val expire = clock.instant().plus(validiteDefi)
        defis[key] = DefiEtat(codeHash = sha256(codeInscription), expire = expire)
        return ResultatDefi.Ok(DefiInscription(defi, expire))
    }

    override fun inscrire(requete: RequeteInscription): ResultatInscription {
        appelsInscrire++
        if (panne == PanneHostile.ERREUR_RESEAU) {
            return ResultatInscription.ErreurReseau("délai réseau dépassé (simulation)")
        }
        val errCode = verifierCode(requete.codeInscription)
        if (errCode != null) return ResultatInscription.Refus(errCode.first, errCode.second)

        val defiEtat = defis[requete.defi.toHex()]
            ?: return ResultatInscription.Refus("DEFI_INVALIDE", "défi inconnu")
        if (defiEtat.utilise || defiEtat.codeHash != sha256(requete.codeInscription) || !clock.instant().isBefore(defiEtat.expire)) {
            return ResultatInscription.Refus("DEFI_EXPIRE", "défi expiré, réutilisé ou non lié au code")
        }
        if (requete.cles.isEmpty()) {
            return ResultatInscription.Refus("REQUETE_VIDE", "aucune clé demandée")
        }
        if (panne == PanneHostile.ATTESTATION_REFUSEE) {
            return ResultatInscription.Refus("ATTESTATION_REFUSEE", "attestation StrongBox refusée (simulation)")
        }

        val pubs = linkedMapOf<String, PublicKey>()
        niveauxRecus.clear()
        for (cle in requete.cles) {
            niveauxRecus[cle.alias] = cle.niveauMateriel
            if (exigerStrongBox && cle.niveauMateriel != NiveauMaterielCle.STRONGBOX) {
                return ResultatInscription.Refus(
                    "STRONGBOX_REQUIS",
                    "la zone exige StrongBox pour ${cle.alias} (reçu ${cle.niveauMateriel.valeurProtocole})",
                )
            }
            if (!attestationValide(cle.attestationPem)) {
                return ResultatInscription.Refus("ATTESTATION_INVALIDE", "attestation absente ou invalide pour ${cle.alias}")
            }
            val pub = try {
                verifierCsr(cle.csrPem, cle.cn)
            } catch (e: Exception) {
                return ResultatInscription.Refus("CSR_INVALIDE", "${cle.alias} : ${e.message}")
            }
            pubs[cle.alias] = pub
        }

        // Consomme le code et le défi de manière atomique une fois toutes les clés validées.
        codes.getValue(requete.codeInscription).utilise = true
        defiEtat.utilise = true

        val emitted = pubs.entries.associate { (alias, pub) ->
            val cn = requete.cles.first { it.alias == alias }.cn
            alias to emettreFeuillePem(cn, pub)
        }
        return ResultatInscription.Ok(ReponseInscription(acARetournerPem(), emitted))
    }

    override fun renouveler(requete: RequeteRenouvellement): ResultatInscription {
        appelsRenouveler++
        if (panne == PanneHostile.ERREUR_RESEAU) {
            return ResultatInscription.ErreurReseau("service indisponible (simulation)")
        }
        val actuel = try {
            CertificateChainValidator.parsePem(requete.certificatActuelPem)
        } catch (e: Exception) {
            return ResultatInscription.Refus("CERT_MTLS_INVALIDE", "certificat courant illisible : ${e.message}")
        }
        try {
            actuel.verify(pki.caCert.publicKey)
            actuel.checkValidity(Date.from(clock.instant()))
        } catch (e: Exception) {
            return ResultatInscription.Refus("CERT_MTLS_REFUSE", "certificat courant non valide : ${e.message}")
        }
        val cnActuel = X500Name.getInstance(actuel.subjectX500Principal.encoded).getRDNs(BCStyle.CN)
            .firstOrNull()?.first?.value?.toString()
        if (cnActuel != requete.cn) {
            return ResultatInscription.Refus("CN_MISMATCH", "CN du certificat mTLS ($cnActuel) ≠ ${requete.cn}")
        }
        val pub = try {
            verifierCsr(requete.csrPem, requete.cn)
        } catch (e: Exception) {
            return ResultatInscription.Refus("CSR_INVALIDE", e.message ?: "CSR refusée")
        }
        val leafPem = emettreFeuillePem(requete.cn, pub)
        return ResultatInscription.Ok(ReponseInscription(acARetournerPem(), mapOf(requete.alias to leafPem)))
    }

    private fun verifierCode(code: String): Pair<String, String>? {
        val etat = codes[code] ?: return "CODE_INVALIDE" to "code d'inscription inconnu"
        if (etat.utilise) return "CODE_DEJA_UTILISE" to "code d'inscription déjà utilisé"
        if (!clock.instant().isBefore(etat.expire)) return "CODE_EXPIRE" to "code d'inscription expiré"
        return null
    }

    private fun attestationValide(pem: String): Boolean {
        val blocks = Regex("-----BEGIN CERTIFICATE-----(.*?)-----END CERTIFICATE-----", RegexOption.DOT_MATCHES_ALL)
            .findAll(pem).toList()
        if (blocks.isEmpty()) return false
        val cf = CertificateFactory.getInstance("X.509")
        return try {
            blocks.all { m ->
                val b64 = m.groupValues[1].replace(Regex("\\s+"), "")
                cf.generateCertificate(ByteArrayInputStream(Base64.getDecoder().decode(b64))) is X509Certificate
            }
        } catch (_: Exception) {
            false
        }
    }

    private fun verifierCsr(csrPem: String, expectedCn: String): PublicKey {
        val match = Regex("-----BEGIN CERTIFICATE REQUEST-----(.*?)-----END CERTIFICATE REQUEST-----", RegexOption.DOT_MATCHES_ALL)
            .find(csrPem) ?: throw IllegalArgumentException("en-tête PEM CSR absent")
        val der = Base64.getDecoder().decode(match.groupValues[1].replace(Regex("\\s+"), ""))
        val csr = PKCS10CertificationRequest(der)
        val verifier = JcaContentVerifierProviderBuilder().setProvider(bcProvider).build(csr.subjectPublicKeyInfo)
        require(csr.isSignatureValid(verifier)) { "signature CSR invalide" }
        val cn = csr.subject.getRDNs(BCStyle.CN).firstOrNull()?.first?.value?.toString()
        require(cn == expectedCn) { "CN CSR '$cn' ≠ '$expectedCn'" }
        val pub = java.security.KeyFactory.getInstance("EC", bcProvider)
            .generatePublic(java.security.spec.X509EncodedKeySpec(csr.subjectPublicKeyInfo.encoded))
        require(pub.algorithm == "EC") { "algorithme non EC interdit (pas de RSA)" }
        return pub
    }

    private fun acARetournerPem(): ByteArray {
        val cert = when (panne) {
            PanneHostile.MAUVAISE_AC -> autrePki.caCert
            PanneHostile.AC_NON_CA -> pki.client("pas-une-ac").certificate
            else -> pki.caCert
        }
        return CertificateChainValidator.toPem(listOf(cert)).toByteArray(Charsets.US_ASCII)
    }

    private fun emettreFeuillePem(cn: String, pub: PublicKey): ByteArray {
        val issuerPki = if (panne == PanneHostile.MAUVAISE_AC) autrePki else pki
        val effectiveCn = if (panne == PanneHostile.MAUVAIS_CN) "mauvais-cn" else cn
        val effectivePub = if (panne == PanneHostile.CLE_PUBLIQUE_DIFFERENTE) TestPki.ecKeyPair().public else pub
        val now = clock.instant()
        val (notBefore, notAfter) = if (panne == PanneHostile.CERTIFICAT_EXPIRE) {
            now.minus(Duration.ofDays(10)) to now.minus(Duration.ofDays(1))
        } else {
            now.minusSeconds(60) to now.plus(validiteCertificat)
        }
        val builder = JcaX509v3CertificateBuilder(
            X500Name.getInstance(issuerPki.caCert.subjectX500Principal.encoded),
            BigInteger(64, random),
            Date.from(notBefore),
            Date.from(notAfter),
            X500Name("CN=$effectiveCn, O=${issuerPki.organisation}"),
            effectivePub,
        )
            .addExtension(Extension.basicConstraints, true, BasicConstraints(false))
            .addExtension(Extension.extendedKeyUsage, false, ExtendedKeyUsage(KeyPurposeId.id_kp_clientAuth))
        val signer = JcaContentSignerBuilder("SHA256withECDSA").build(issuerPki.caKeys.private)
        val cert = JcaX509CertificateConverter().getCertificate(builder.build(signer))
        return CertificateChainValidator.toPem(listOf(cert)).toByteArray(Charsets.US_ASCII)
    }

    private fun sha256(text: String): String =
        java.security.MessageDigest.getInstance("SHA-256").digest(text.toByteArray(Charsets.UTF_8)).toHex()

    private fun ByteArray.toHex(): String = joinToString("") { "%02x".format(it) }
}
