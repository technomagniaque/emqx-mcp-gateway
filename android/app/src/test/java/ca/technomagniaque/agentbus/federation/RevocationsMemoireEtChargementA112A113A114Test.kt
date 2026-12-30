package ca.technomagniaque.agentbus.federation

import ca.technomagniaque.agentbus.bus.BusMessage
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
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.File
import java.math.BigInteger
import java.security.KeyPair
import java.security.PrivateKey
import java.security.SecureRandom
import java.security.Signature
import java.security.cert.X509Certificate
import java.time.Instant
import java.util.Base64
import java.util.Date

object WorkerRevocations128MoA112 {
    @JvmStatic
    fun main(args: Array<String>) {
        val fichier = File(args[0])
        val now = Instant.now()
        val caHl = TestPki("CA HL", "organisation-a")
        val caApp = TestPki("CA App", "organisation-a")
        val admin = issue(caHl, "admin-organisation-a")
        val confBase = ConfianceLocale.depuisJson(
            TestPki.confianceJsonPourTest("organisation-a", "zone-a", "claude@serveur-a", "standard", caApp.caCert, caHl.caCert),
        )
        // 14 listes de ~670 Kio (~9,4 Mio sur disque) doivent tenir dans -Xmx128m en écriture et relecture.
        val empreintes = (0 until 9_999).map { "%064x".format(it + 1) }
        val ctrl = issue(caHl, "controleur-zone-a")
        val lots = (1..14).map { idx ->
            val revs = listOf("%064x".format(idx * 1_000_000)) + empreintes
            val corps = CanonicalJson.compact(
                linkedMapOf(
                    "v" to 1,
                    "organisation" to "organisation-a",
                    "mandat" to 1,
                    "version" to idx,
                    "emis" to LectureStricteProtocole.ecrireDateUtc(now.minusSeconds((20 - idx).toLong())),
                    "revoques" to revs,
                    "groupes" to emptyList<String>(),
                    "pour_zone" to "zone-a",
                    "documents_gardes" to emptyList<String>(),
                ),
            )
            val sig = Signature.getInstance("SHA256withECDSA").apply {
                initSign(ctrl.second.private)
                update(("agentbus-revocations-v1\n$corps").toByteArray(Charsets.UTF_8))
            }.sign()
            CanonicalJson.compact(
                mapOf(
                    "corps" to corps,
                    "cert_pem" to CertificateChainValidator.toPem(listOf(ctrl.first)),
                    "sig" to Base64.getEncoder().encodeToString(sig),
                ),
            )
        }
        val mag1 = MagasinRevocations(fichier)
        val res1 = mag1.recevoirLot(lots, confBase, now)
        check(res1.retenues.size == 14 && res1.ecartees.isEmpty()) {
            "retenues=${res1.retenues.size} ecartees=${res1.ecartees.values.map { it.code }}"
        }
        check(res1.erreurEcriture == null) { "écriture 128 Mo échouée : ${res1.erreurEcriture}" }
        check(fichier.length() in (8L * 1024L * 1024L + 1)..(12L * 1024L * 1024L)) {
            "taille attendue entre 8 et 12 Mio : ${fichier.length()}"
        }
        val mag2 = MagasinRevocations(fichier)
        check(!mag2.fichierAbime && mag2.documentsGardes().isNotEmpty()) {
            "relecture 128 Mo échouée : abime=${mag2.fichierAbime} msg=${mag2.avertissementChargement}"
        }
        // Admin supplémentaire sans réencoder les autres listes à chaque entrée
        val corpsAdmin = CanonicalJson.compact(
            linkedMapOf(
                "v" to 1,
                "organisation" to "organisation-a",
                "mandat" to 1,
                "version" to 1,
                "emis" to LectureStricteProtocole.ecrireDateUtc(now),
                "revoques" to emptyList<String>(),
                "groupes" to emptyList<String>(),
                "pour_zone" to null,
                "documents_gardes" to emptyList<String>(),
            ),
        )
        val sigAdmin = Signature.getInstance("SHA256withECDSA").apply {
            initSign(admin.second.private)
            update(("agentbus-revocations-v1\n$corpsAdmin").toByteArray(Charsets.UTF_8))
        }.sign()
        val docAdmin = CanonicalJson.compact(
            mapOf("corps" to corpsAdmin, "cert_pem" to CertificateChainValidator.toPem(listOf(admin.first)), "sig" to Base64.getEncoder().encodeToString(sigAdmin)),
        )
        val res2 = mag2.recevoirLot(listOf(docAdmin), confBase, now)
        check(res2.erreurEcriture == null) { "écriture lot 2 échouée : ${res2.erreurEcriture}" }
        println("OK_REV_128M taille=${fichier.length()}")
    }

    private fun issue(pki: TestPki, cn: String): Pair<X509Certificate, KeyPair> {
        val kp = TestPki.ecKeyPair()
        val now = System.currentTimeMillis()
        val b = JcaX509v3CertificateBuilder(
            X500Name.getInstance(pki.caCert.subjectX500Principal.encoded),
            BigInteger(64, SecureRandom()),
            Date(now - 60_000),
            Date(now + 86_400_000L),
            X500Name("CN=$cn, O=${pki.organisation}"),
            kp.public,
        )
        b.addExtension(Extension.basicConstraints, true, BasicConstraints(false))
        b.addExtension(Extension.extendedKeyUsage, false, ExtendedKeyUsage(KeyPurposeId.id_kp_clientAuth))
        return JcaX509CertificateConverter().getCertificate(b.build(JcaContentSignerBuilder("SHA256withECDSA").build(pki.caKeys.private))) to kp
    }
}

class RevocationsMemoireEtChargementA112A113A114Test {

    @get:Rule
    val tmp = TemporaryFolder()

    private fun issueCert(pki: TestPki, cn: String, ou: String? = null): Pair<X509Certificate, KeyPair> {
        val kp = TestPki.ecKeyPair()
        val now = System.currentTimeMillis()
        val sujet = if (ou != null) X500Name("CN=$cn, OU=$ou, O=${pki.organisation}") else X500Name("CN=$cn, O=${pki.organisation}")
        val b = JcaX509v3CertificateBuilder(
            X500Name.getInstance(pki.caCert.subjectX500Principal.encoded),
            BigInteger(64, SecureRandom()),
            Date(now - 60_000),
            Date(now + 86_400_000L),
            sujet,
            kp.public,
        )
        b.addExtension(Extension.basicConstraints, true, BasicConstraints(false))
        b.addExtension(Extension.extendedKeyUsage, false, ExtendedKeyUsage(KeyPurposeId.id_kp_clientAuth))
        return JcaX509CertificateConverter().getCertificate(b.build(JcaContentSignerBuilder("SHA256withECDSA").build(pki.caKeys.private))) to kp
    }

    private fun signerListe(
        org: String,
        version: Int,
        emis: Instant,
        revoques: List<String>,
        cert: X509Certificate,
        cle: PrivateKey,
    ): String {
        val corps = CanonicalJson.compact(
            linkedMapOf(
                "v" to 1,
                "organisation" to org,
                "mandat" to 1,
                "version" to version,
                "emis" to LectureStricteProtocole.ecrireDateUtc(emis),
                "revoques" to revoques,
                "groupes" to emptyList<String>(),
                "pour_zone" to null,
                "documents_gardes" to emptyList<String>(),
            ),
        )
        val sig = Signature.getInstance("SHA256withECDSA").apply {
            initSign(cle)
            update(("agentbus-revocations-v1\n$corps").toByteArray(Charsets.UTF_8))
        }.sign()
        return CanonicalJson.compact(
            mapOf("corps" to corps, "cert_pem" to CertificateChainValidator.toPem(listOf(cert)), "sig" to Base64.getEncoder().encodeToString(sig)),
        )
    }

    @Test
    fun a112_limiteBorneePour128MoEtErreurLecturePassagereGardeFichierSain() {
        assertTrue(
            "A112 : la limite des révocations doit tenir dans 128 Mo (<= 12 Mio), actuel=${MagasinRevocations.MAX_TAILLE_FICHIER_OCTETS}",
            MagasinRevocations.MAX_TAILLE_FICHIER_OCTETS <= 12 * 1024 * 1024,
        )

        val dir = tmp.newFolder("a112-128m")
        val f128 = File(dir, "rev-128m.json")
        val javaBin = File(System.getProperty("java.home"), "bin/java").absolutePath
        val proc = ProcessBuilder(
            javaBin,
            "-Xmx128m",
            "-cp",
            System.getProperty("java.class.path"),
            WorkerRevocations128MoA112::class.java.name,
            f128.absolutePath,
        ).redirectErrorStream(true).start()
        val sortie = proc.inputStream.bufferedReader().readText()
        assertEquals("A112 128 Mo doit réussir :\n$sortie", 0, proc.waitFor())
        assertTrue(sortie.contains("OK_REV_128M"))

        // Erreur de lecture passagère (IOException via chmod 000) : ne doit JAMAIS renommer/perdre un fichier sain !
        val now = Instant.now()
        val caHl = TestPki("CA HL", "organisation-a")
        val caApp = TestPki("CA App", "organisation-a")
        val admin = issueCert(caHl, "admin-organisation-a")
        val agent = issueCert(caApp, "agent-bad", "principal")
        val confBase = ConfianceLocale.depuisJson(
            TestPki.confianceJsonPourTest("organisation-a", "zone-a", "claude@serveur-a", "standard", caApp.caCert, caHl.caCert),
        )
        val dirIo = tmp.newFolder("a112-io")
        val fSain = File(dirIo, "agentbus-revocations.json")
        val magInit = MagasinRevocations(fSain)
        magInit.recevoir(
            signerListe("organisation-a", 1, now.minusSeconds(10), listOf(CertificateChainValidator.sha256Certificat(agent.first)), admin.first, admin.second.private),
            confBase,
            now,
        )
        assertTrue(fSain.isFile)
        assertTrue(fSain.setReadable(false, false))
        try {
            val magIo = MagasinRevocations(fSain)
            assertTrue("le fichier sain doit rester en place sur erreur de lecture passagère", fSain.exists())
            assertTrue(
                "aucune copie .illisible-* ne doit être créée pour un fichier sain",
                dirIo.listFiles { _, n -> n.contains(".illisible-") }.orEmpty().isEmpty(),
            )
            assertFalse(magIo.avertissementChargement.isNullOrBlank())
        } finally {
            fSain.setReadable(true, false)
        }
        val magRetabli = MagasinRevocations(fSain)
        assertEquals("une fois la lecture rétablie, la liste saine est rechargée", 1, magRetabli.documentsGardes().size)
    }

    @Test
    fun a113_alerteNestLeveeQueSiToutesLesListesDuLotSontValides() {
        val now = Instant.now()
        val caHl = TestPki("CA HL", "organisation-a")
        val caApp = TestPki("CA App", "organisation-a")
        val autrePki = TestPki("Autre", "organisation-a")
        val admin = issueCert(caHl, "admin-organisation-a")
        val inconnu = issueCert(autrePki, "admin-organisation-a")
        val confBase = ConfianceLocale.depuisJson(
            TestPki.confianceJsonPourTest("organisation-a", "zone-a", "claude@serveur-a", "standard", caApp.caCert, caHl.caCert),
        )
        val dir = tmp.newFolder("a113")
        val f = File(dir, "agentbus-revocations.json")
        f.writeText("{tronque", Charsets.UTF_8)

        val mag = MagasinRevocations(f)
        assertTrue(mag.fichierAbime)

        val bonne = signerListe("organisation-a", 1, now.minusSeconds(10), emptyList(), admin.first, admin.second.private)
        val mauvaise = signerListe("organisation-a", 2, now.minusSeconds(5), emptyList(), inconnu.first, inconnu.second.private)

        // Lot mixte (1 valide + 1 refusée) : l'alerte ne doit PAS être levée.
        val resMixte = mag.recevoirLot(listOf(bonne, mauvaise), confBase, now)
        assertEquals(1, resMixte.retenues.size)
        assertEquals(1, resMixte.ecartees.size)
        assertTrue("A113 : un lot contenant une liste refusée ne doit pas lever l'alerte", mag.fichierAbime)
        assertFalse(mag.avertissementChargement.isNullOrBlank())

        // Lot entièrement valide : cette fois l'alerte est levée.
        val bonne2 = signerListe("organisation-a", 3, now.minusSeconds(2), emptyList(), admin.first, admin.second.private)
        val resSain = mag.recevoirLot(listOf(bonne2), confBase, now)
        assertTrue(resSain.ecartees.isEmpty())
        assertFalse("après un lot 100 % valide, l'alerte doit être levée", mag.fichierAbime)
    }

    @Test
    fun a114_erreurLectureAntiRejeuNePlantePasLeChargement() {
        val now = Instant.now()
        val expire = now.plusSeconds(300)
        val dir = tmp.newFolder("a114")
        val fBoite = File(dir, "agentbus-boite-et-rejeu.json")
        val boite1 = BoiteEtAntiRejeu(fichierDisque = fBoite)
        boite1.enregistrerMessageEtRejeu(
            BusMessage(
                id = "msg-a114-1",
                from = "agent@mob-autre",
                to = "agent@mob1",
                text = "salut",
                thread = null,
                replyTo = null,
                data = null,
                sentAt = "2026-12-30T12:00:00Z",
                senderAccount = "organisation-a/passerelle-1",
                receivedAt = "2026-12-30T12:00:01Z",
                organisation = "organisation-a",
                zoneOrigine = "zone-a",
                zoneDestination = "zone-a",
                expireEpochSec = expire.epochSecond,
            ),
            expire,
            now,
        )

        val fRejeu = File(dir, "${fBoite.name}.rejeu")
        assertTrue(fRejeu.isFile)
        assertTrue(fRejeu.setReadable(false, false))
        try {
            // Ne doit lever aucune exception non attrapée (ni en synchrone ni en asynchrone).
            val boite2 = BoiteEtAntiRejeu(fichierDisque = fBoite)
            assertEquals(1, boite2.messages().size)
            assertTrue("le fichier .rejeu sain mais illisible temporairement reste sur disque", fRejeu.exists())
            assertFalse(boite2.avertissementChargement.isNullOrBlank())

            val boiteAsync = BoiteEtAntiRejeu(fichierDisque = fBoite, chargerAsynchrone = true)
            assertEquals(1, boiteAsync.messages().size)
            assertFalse(boiteAsync.avertissementChargement.isNullOrBlank())

            val magAsync = MagasinRevocations(File(dir, "rev-async.json").apply { writeText("{\"v\":1,\"documents\":{},\"derniere_emission\":\"\",\"derniere_reception\":\"\"}") }, chargerAsynchrone = true)
            assertFalse(magAsync.chargeeDeFaconSynchrone)
            assertTrue(magAsync.documentsGardes().isEmpty())
        } finally {
            fRejeu.setReadable(true, false)
        }
    }
}
