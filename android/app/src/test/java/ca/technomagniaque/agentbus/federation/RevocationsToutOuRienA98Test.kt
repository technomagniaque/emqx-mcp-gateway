package ca.technomagniaque.agentbus.federation

import ca.technomagniaque.agentbus.bus.CanonicalJson
import ca.technomagniaque.agentbus.crypto.CertificateChainValidator
import ca.technomagniaque.agentbus.tls.TestPki
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.asn1.x509.BasicConstraints
import org.bouncycastle.asn1.x509.ExtendedKeyUsage
import org.bouncycastle.asn1.x509.Extension
import org.bouncycastle.asn1.x509.KeyPurposeId
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.math.BigInteger
import java.security.KeyPair
import java.security.PrivateKey
import java.security.SecureRandom
import java.security.Signature
import java.security.cert.X509Certificate
import java.time.Instant
import java.util.Base64
import java.util.Date

class RevocationsToutOuRienA98Test {

    @get:Rule
    val tmp = TemporaryFolder()

    private fun issueCert(
        pki: TestPki,
        cn: String,
        ou: String? = null,
    ): Pair<X509Certificate, KeyPair> {
        val kp = TestPki.ecKeyPair()
        val now = System.currentTimeMillis()
        val subject = if (ou != null) X500Name("CN=$cn, OU=$ou, O=${pki.organisation}") else X500Name("CN=$cn, O=${pki.organisation}")
        val builder = JcaX509v3CertificateBuilder(
            X500Name.getInstance(pki.caCert.subjectX500Principal.encoded),
            BigInteger(64, SecureRandom()),
            Date(now - 60_000),
            Date(now + 86_400_000L),
            subject,
            kp.public,
        )
        builder.addExtension(Extension.basicConstraints, true, BasicConstraints(false))
        builder.addExtension(Extension.extendedKeyUsage, false, ExtendedKeyUsage(KeyPurposeId.id_kp_clientAuth))
        val signer = JcaContentSignerBuilder("SHA256withECDSA").build(pki.caKeys.private)
        return JcaX509CertificateConverter().getCertificate(builder.build(signer)) to kp
    }

    private fun signerListe(
        organisation: String,
        mandat: Int,
        version: Int,
        emis: Instant,
        revoques: List<String>,
        pourZone: String?,
        cert: X509Certificate,
        cle: PrivateKey,
    ): String {
        val corps = CanonicalJson.compact(
            linkedMapOf(
                "v" to 1,
                "organisation" to organisation,
                "mandat" to mandat,
                "version" to version,
                "emis" to LectureStricteProtocole.ecrireDateUtc(emis),
                "revoques" to revoques,
                "groupes" to emptyList<String>(),
                "pour_zone" to pourZone,
                "documents_gardes" to emptyList<String>(),
            ),
        )
        val sig = Signature.getInstance("SHA256withECDSA").apply {
            initSign(cle)
            update(("agentbus-revocations-v1\n$corps").toByteArray(Charsets.UTF_8))
        }.sign()
        return CanonicalJson.compact(
            mapOf(
                "corps" to corps,
                "cert_pem" to CertificateChainValidator.toPem(listOf(cert)),
                "sig" to Base64.getEncoder().encodeToString(sig),
            ),
        )
    }

    private fun estRevoque(conf: ConfianceLocale, cert: X509Certificate, now: Instant): Boolean =
        try {
            conf.verifierCertificat(CertificateChainValidator.toPem(listOf(cert)), "organisation-a", now)
            false
        } catch (e: ErreurFederationProtocole) {
            e.code == "certificat_revoque"
        }

    @Test
    fun documentContradictoireAvecBonneListeAutreSignataire_neFaitPasDisparaitreAncienneRevocation() {
        val caHl = TestPki("CA HL", "organisation-a")
        val caApp = TestPki("CA App", "organisation-a")
        val base = ConfianceLocale.depuisJson(
            TestPki.confianceJsonPourTest("organisation-a", "zone-a", "claude@serveur-a", "standard", caApp.caCert, caHl.caCert),
        )
        val now = Instant.now()
        val ctrl = issueCert(caHl, "controleur-zone-a")
        val admin = issueCert(caHl, "admin-organisation-a")
        val agentA = issueCert(caApp, "agent-a", "principal")
        val agentB = issueCert(caApp, "agent-b", "principal")
        val agentC = issueCert(caApp, "agent-c", "principal")
        val shaA = CertificateChainValidator.sha256Certificat(agentA.first)
        val shaB = CertificateChainValidator.sha256Certificat(agentB.first)
        val shaC = CertificateChainValidator.sha256Certificat(agentC.first)

        val fichier = tmp.newFile("rev-a98-contradictoire.json").apply { delete() }
        val magasin = MagasinRevocations(fichier)

        // Étape initiale : v1={A}, puis v5={B} -> {A} passe en :ancienne: et {B} est la courante
        val l1 = signerListe("organisation-a", 1, 1, now.minusSeconds(30), listOf(shaA), "zone-a", ctrl.first, ctrl.second.private)
        val l5 = signerListe("organisation-a", 1, 5, now.minusSeconds(20), listOf(shaB), "zone-a", ctrl.first, ctrl.second.private)
        magasin.recevoirLot(listOf(l1, l5), base, now)

        // Lot fautif : v5 contradictoire ={A, B} + bonne liste admin révoquant C
        val l5Contradictoire = signerListe(
            "organisation-a", 1, 5, now.minusSeconds(10), listOf(shaA, shaB), "zone-a", ctrl.first, ctrl.second.private,
        )
        val lAdminBonne = signerListe(
            "organisation-a", 1, 1, now.minusSeconds(10), listOf(shaC), null, admin.first, admin.second.private,
        )
        val res = magasin.recevoirLot(listOf(l5Contradictoire, lAdminBonne), base, now)

        assertEquals("document_contradictoire", res.ecartees[l5Contradictoire]?.code)
        assertTrue("A doit rester révoqué en direct", estRevoque(res.confiance, agentA.first, now))
        assertTrue("B doit rester révoqué en direct", estRevoque(res.confiance, agentB.first, now))
        assertTrue("C (bonne liste) doit être révoqué", estRevoque(res.confiance, agentC.first, now))

        // Redémarrage : relire le fichier sur disque
        val confApresRedemarrage = MagasinRevocations(fichier).appliquerSur(base, now)
        assertTrue("A98 : A doit rester révoqué après redémarrage", estRevoque(confApresRedemarrage, agentA.first, now))
        assertTrue("B doit rester révoqué après redémarrage", estRevoque(confApresRedemarrage, agentB.first, now))
        assertTrue("C doit rester révoqué après redémarrage", estRevoque(confApresRedemarrage, agentC.first, now))
    }

    @Test
    fun tropDeListesAvecBonneListeAutreSignataire_neFaitPasDisparaitreAnciennesRevocations() {
        val caHl = TestPki("CA HL", "organisation-a")
        val caApp = TestPki("CA App", "organisation-a")
        val base = ConfianceLocale.depuisJson(
            TestPki.confianceJsonPourTest("organisation-a", "zone-a", "claude@serveur-a", "standard", caApp.caCert, caHl.caCert),
        )
        val now = Instant.now()
        val ctrl = issueCert(caHl, "controleur-zone-a")
        val admin = issueCert(caHl, "admin-organisation-a")
        val agents = (1..18).map { idx -> issueCert(caApp, "agent-t$idx", "principal") }
        val shas = agents.map { CertificateChainValidator.sha256Certificat(it.first) }

        val fichier = tmp.newFile("rev-a98-trop.json").apply { delete() }
        val magasin = MagasinRevocations(fichier)

        // Remplir les 16 anciennes (v1..v16, chacune un agent distinct) + v17 (agent 17)
        val initiales = (0 until 17).map { i ->
            signerListe("organisation-a", 1, i + 1, now.minusSeconds(100L - i), listOf(shas[i]), "zone-a", ctrl.first, ctrl.second.private)
        }
        magasin.recevoirLot(initiales, base, now)

        // v18 ne reprend aucune des 17 précédentes -> doit refuser avec trop_de_listes sans rien perdre,
        // tandis que la liste d'admin révoquant agent 18 est acceptée.
        val l18Trop = signerListe(
            "organisation-a", 1, 18, now.minusSeconds(5), listOf("f".repeat(64)), "zone-a", ctrl.first, ctrl.second.private,
        )
        val lAdminBonne = signerListe(
            "organisation-a", 1, 1, now.minusSeconds(5), listOf(shas[17]), null, admin.first, admin.second.private,
        )
        val res = magasin.recevoirLot(listOf(l18Trop, lAdminBonne), base, now)
        assertEquals("trop_de_listes", res.ecartees[l18Trop]?.code)

        val confApresRedemarrage = MagasinRevocations(fichier).appliquerSur(base, now)
        for (i in 0 until 18) {
            assertTrue("agent ${i + 1} doit être révoqué après redémarrage", estRevoque(confApresRedemarrage, agents[i].first, now))
        }
    }
}
