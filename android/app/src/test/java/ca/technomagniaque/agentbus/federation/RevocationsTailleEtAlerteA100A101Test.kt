package ca.technomagniaque.agentbus.federation

import ca.technomagniaque.agentbus.bus.CanonicalJson
import ca.technomagniaque.agentbus.crypto.CertificateChainValidator
import ca.technomagniaque.agentbus.mqtt.BusClient
import ca.technomagniaque.agentbus.mqtt.BusState
import ca.technomagniaque.agentbus.mqtt.InternetAvailability
import ca.technomagniaque.agentbus.tls.TestPki
import com.hivemq.client.mqtt.datatypes.MqttTopic
import com.hivemq.client.mqtt.mqtt5.message.publish.Mqtt5Publish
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
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.File
import java.lang.reflect.Proxy
import java.math.BigInteger
import java.security.KeyPair
import java.security.PrivateKey
import java.security.SecureRandom
import java.security.Signature
import java.security.cert.X509Certificate
import java.time.Instant
import java.util.Base64
import java.util.Date

class RevocationsTailleEtAlerteA100A101Test {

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

    private fun fauxPublish(topicStr: String, payloadBytes: ByteArray): Mqtt5Publish =
        Proxy.newProxyInstance(
            Mqtt5Publish::class.java.classLoader,
            arrayOf(Mqtt5Publish::class.java),
        ) { _, method, _ ->
            when (method.name) {
                "getTopic" -> MqttTopic.of(topicStr)
                "getPayloadAsBytes" -> payloadBytes
                else -> null
            }
        } as Mqtt5Publish

    @Test
    fun a100_plusDe8MioDeListesSurvieAuRedemarrage_etDepassementRefuseSansPerdreAnciennes() {
        val caHl = TestPki("CA HL", "organisation-a")
        val caApp = TestPki("CA App", "organisation-a")
        val base = ConfianceLocale.depuisJson(
            TestPki.confianceJsonPourTest("organisation-a", "zone-a", "claude@serveur-a", "standard", caApp.caCert, caHl.caCert),
        )
        val now = Instant.now()
        val ctrl = issueCert(caHl, "controleur-zone-a")
        val agentCible = issueCert(caApp, "agent-gros", "principal")
        val shaCible = CertificateChainValidator.sha256Certificat(agentCible.first)

        val fichier = tmp.newFile("rev-gros.json").apply { delete() }
        val magasin = MagasinRevocations(fichier)

        // 14 listes d'environ 670 Kio chacune (10 000 empreintes distinctes chacune) = > 9 Mio sur disque !
        val empreintesBase = (0 until 9999).map { idx -> String.format("%064x", idx + 1) }
        val listes = (1..14).map { v ->
            val revs = if (v == 1) listOf(shaCible) + empreintesBase else listOf(String.format("%064x", v * 1_000_000)) + empreintesBase
            signerListe("organisation-a", 1, v, now.minusSeconds(100L - v), revs, "zone-a", ctrl.first, ctrl.second.private)
        }
        val res = magasin.recevoirLot(listes, base, now)
        assertNull("pas d'erreur d'écriture attendue", res.erreurEcriture)
        assertTrue("le fichier persisté doit dépasser 8 Mio (actuel=${fichier.length()})", fichier.length() > 8L * 1024L * 1024L)

        // Redémarrage : le nouveau MagasinRevocations doit relire > 8 Mio sans perdre aucune révocation !
        val magasinRedemarre = MagasinRevocations(fichier)
        assertFalse("A100 : > 8 Mio de listes valides ne doivent pas déclarer le fichier abîmé", magasinRedemarre.fichierAbime)
        assertEquals(14, magasinRedemarre.documentsGardes().size)
        val confApres = magasinRedemarre.appliquerSur(base, now)
        val refus = try {
            confApres.verifierCertificat(CertificateChainValidator.toPem(listOf(agentCible.first)), "organisation-a", now)
            null
        } catch (e: ErreurFederationProtocole) {
            e.code
        }
        assertEquals("agent-gros doit rester révoqué après redémarrage (> 8 Mio)", "certificat_revoque", refus)

        // Dépassement du plafond partagé lecture/écriture : la nouvelle liste est refusée sans perdre les anciennes.
        val ctrl2 = issueCert(caHl, "controleur-zone-a")
        val fPlafond = tmp.newFile("rev-plafond.json").apply { delete() }
        val magPlafond = MagasinRevocations(fPlafond, maxTailleFichierOctets = 4096)
        val petiteBonne = signerListe("organisation-a", 1, 1, now.minusSeconds(20), listOf(shaCible), "zone-a", ctrl.first, ctrl.second.private)
        val resPetit = magPlafond.recevoirLot(listOf(petiteBonne), base, now)
        assertNull(resPetit.erreurEcriture)

        val tropGrosse = signerListe(
            "organisation-a",
            1,
            2,
            now.minusSeconds(10),
            (1..120).map { String.format("%064x", it) },
            "zone-a",
            ctrl2.first,
            ctrl2.second.private,
        )
        val resDepasse = magPlafond.recevoirLot(listOf(tropGrosse), base, now)
        assertEquals("trop_de_listes", resDepasse.ecartees[tropGrosse]?.code)
        val magPlafondRelu = MagasinRevocations(fPlafond, maxTailleFichierOctets = 4096)
        assertFalse(magPlafondRelu.fichierAbime)
        assertEquals(1, magPlafondRelu.documentsGardes().size)
    }

    @Test
    fun a101_alerteRevocationsSurvitADeuxDemarragesEtNestLeveeQuApresListesValidesPasserelle() {
        val caHl = TestPki("CA HL", "organisation-a")
        val caApp = TestPki("CA App", "organisation-a")
        val now = Instant.now()
        val admin = issueCert(caHl, "admin-organisation-a")
        val zone = MaZone(
            zoneId = "zone-a",
            nomZone = "Zone A",
            organisationId = "organisation-a",
            nomOrganisation = "Org A",
            caPem = CertificateChainValidator.toPem(listOf(caApp.caCert)),
            caSha256 = CertificateChainValidator.sha256Certificat(caApp.caCert),
            identiteMachine = "mob-a101",
            serveurInscriptionUrl = "https://join.exemple.org:8443",
            groupe = RattachementGroupe("principal", TypeControleur.PRINCIPAL, "claude@serveur-a"),
            criticite = NiveauCriticite.STANDARD,
            acces = listOf(AccesPasserelle("127.0.0.1", 8883)),
            inscritLe = now.toString(),
            confianceJson = TestPki.confianceJsonPourTest("organisation-a", "zone-a", "claude@serveur-a", "standard", caApp.caCert, caHl.caCert),
        )

        val fichier = tmp.newFile("rev-alerte.json").apply { writeText("{corrompu") }

        // 1er démarrage : fichier abîmé détecté et mis de côté
        val mag1 = MagasinRevocations(fichier)
        assertTrue("1er démarrage doit alerter", mag1.fichierAbime)
        assertFalse(mag1.avertissementChargement.isNullOrBlank())

        // 2e démarrage SANS aucune liste reçue de la passerelle : l'alerte DOIT persister !
        val mag2 = MagasinRevocations(fichier)
        assertTrue("A101 : 2e démarrage sans listes reçues doit toujours alerter", mag2.fichierAbime)
        assertFalse("A101 : avertissementChargement doit toujours être présent au 2e démarrage", mag2.avertissementChargement.isNullOrBlank())

        val etats = mutableListOf<BusState>()
        val client = BusClient(
            ca = zone.caCertificate(),
            identiteMachine = zone.identiteMachine,
            instance = "i-a101",
            listener = { etats += it },
            candidates = { emptyList() },
            internet = { InternetAvailability.Unavailable("test") },
            zone = zone,
            magasinRevocations = mag2,
        )
        assertTrue("état initial doit signaler revocationsAbimees", client.etatActuel().revocationsAbimees)

        // Réception d'une liste invalide ne lève PAS l'alerte
        val topicDescente = "federation/v1/descente/OU=principal,CN=${zone.cnCertificat}"
        client.traiterPublicationPourTest(
            fauxPublish(topicDescente, """{"v":1,"revocations":["invalide"]}""".toByteArray(Charsets.UTF_8)),
            "organisation-a/passerelle-gw1",
        )
        assertTrue("une liste invalide ne lève pas l'alerte", mag2.fichierAbime)

        // Réception d'une bonne liste de la passerelle -> lève l'alerte en mémoire et sur disque !
        val bonneListe = signerListe(
            "organisation-a", 1, 1, now.minusSeconds(10), listOf("0".repeat(64)), null, admin.first, admin.second.private,
        )
        client.traiterPublicationPourTest(
            fauxPublish(topicDescente, CanonicalJson.compact(linkedMapOf("v" to 1, "revocations" to listOf(bonneListe))).toByteArray(Charsets.UTF_8)),
            "organisation-a/passerelle-gw1",
        )
        assertFalse("A101 : bonne liste reçue doit lever l'alerte sur le magasin", mag2.fichierAbime)
        assertNull(mag2.avertissementChargement)
        assertFalse("A101 : BusState doit lever revocationsAbimees", client.etatActuel().revocationsAbimees)

        // 3e démarrage après réception de la bonne liste : plus d'alerte !
        val mag3 = MagasinRevocations(fichier)
        assertFalse("après réception d'une bonne liste, le redémarrage suivant ne doit plus alerter", mag3.fichierAbime)
        assertNull(mag3.avertissementChargement)
    }
}
