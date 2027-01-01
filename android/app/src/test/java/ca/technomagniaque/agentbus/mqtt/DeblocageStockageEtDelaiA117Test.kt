package ca.technomagniaque.agentbus.mqtt

import ca.technomagniaque.agentbus.bus.BusMessage
import ca.technomagniaque.agentbus.bus.CanonicalJson
import ca.technomagniaque.agentbus.crypto.CertificateChainValidator
import ca.technomagniaque.agentbus.federation.AccesPasserelle
import ca.technomagniaque.agentbus.federation.BoiteEtAntiRejeu
import ca.technomagniaque.agentbus.federation.ConfianceLocale
import ca.technomagniaque.agentbus.federation.EnveloppeMessage
import ca.technomagniaque.agentbus.federation.LectureStricteProtocole
import ca.technomagniaque.agentbus.federation.MaZone
import ca.technomagniaque.agentbus.federation.MagasinRevocations
import ca.technomagniaque.agentbus.federation.NiveauCriticite
import ca.technomagniaque.agentbus.federation.RattachementGroupe
import ca.technomagniaque.agentbus.federation.TypeControleur
import ca.technomagniaque.agentbus.tls.TestPki
import com.hivemq.client.mqtt.MqttClientState
import com.hivemq.client.mqtt.datatypes.MqttTopic
import com.hivemq.client.mqtt.mqtt5.Mqtt5AsyncClient
import com.hivemq.client.mqtt.mqtt5.message.publish.Mqtt5Publish
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.asn1.x509.BasicConstraints
import org.bouncycastle.asn1.x509.ExtendedKeyUsage
import org.bouncycastle.asn1.x509.Extension
import org.bouncycastle.asn1.x509.KeyPurposeId
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder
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
import java.security.SecureRandom
import java.security.Signature
import java.security.cert.X509Certificate
import java.time.Instant
import java.time.temporal.ChronoUnit
import java.util.Base64
import java.util.Date
import java.util.concurrent.CompletableFuture
import java.util.concurrent.CopyOnWriteArrayList

/**
 * A117 :
 * 1) un fichier local bloqué au démarrage est relu / débloqué dès qu'il redevient accessible sans relancer l'app ;
 * 2) un message bien écrit ne remet pas le délai de stockage à 5 s tant qu'une écriture de révocations est en échec,
 *    et le délai ne revient à 5 s qu'après un lot entier réussi.
 */
class DeblocageStockageEtDelaiA117Test {

    @get:Rule
    val tmpDir = TemporaryFolder()

    private fun emettreFeuille(pki: TestPki, cn: String, ou: String? = null): Pair<KeyPair, X509Certificate> {
        val kp = TestPki.ecKeyPair()
        val now = System.currentTimeMillis()
        val sujet = if (ou != null) X500Name("CN=$cn, OU=$ou, O=${pki.organisation}") else X500Name("CN=$cn, O=${pki.organisation}")
        val builder = JcaX509v3CertificateBuilder(
            X500Name.getInstance(pki.caCert.subjectX500Principal.encoded),
            BigInteger(64, SecureRandom()),
            Date(now - 60_000),
            Date(now + 86_400_000L),
            sujet,
            kp.public,
        )
        builder.addExtension(Extension.basicConstraints, true, BasicConstraints(false))
        builder.addExtension(Extension.extendedKeyUsage, false, ExtendedKeyUsage(KeyPurposeId.id_kp_clientAuth))
        val signer = JcaContentSignerBuilder("SHA256withECDSA").build(pki.caKeys.private)
        return kp to JcaX509CertificateConverter().getCertificate(builder.build(signer))
    }

    private fun signerRevocation(admin: Pair<KeyPair, X509Certificate>, version: Int, now: Instant): String {
        val corps = CanonicalJson.compact(
            linkedMapOf(
                "v" to 1,
                "organisation" to "organisation-a",
                "mandat" to 1,
                "version" to version,
                "emis" to LectureStricteProtocole.ecrireDateUtc(now),
                "revoques" to emptyList<String>(),
                "groupes" to emptyList<String>(),
                "pour_zone" to null,
                "documents_gardes" to emptyList<String>(),
            ),
        )
        val sig = Signature.getInstance("SHA256withECDSA").run {
            initSign(admin.first.private)
            update(("agentbus-revocations-v1\n$corps").toByteArray(Charsets.UTF_8))
            sign()
        }
        return CanonicalJson.compact(
            linkedMapOf(
                "corps" to corps,
                "cert_pem" to CertificateChainValidator.toPem(listOf(admin.second)),
                "sig" to Base64.getEncoder().encodeToString(sig),
            ),
        )
    }

    private fun signerEnveloppe(
        auteur: Pair<KeyPair, X509Certificate>,
        passerelle: Pair<KeyPair, X509Certificate>,
        now: Instant,
        id: String,
        destMachine: String,
    ): ByteArray {
        val corps = CanonicalJson.compact(
            linkedMapOf(
                "v" to 1,
                "id" to id,
                "zone_origine" to "zone-a",
                "organisation" to "organisation-a",
                "zone_destination" to "zone-a",
                "nature" to "donnee",
                "sujet" to "info/test",
                "de" to "agent@mob-autre",
                "vers" to "agent@$destMachine",
                "texte" to "message $id",
                "fil" to null,
                "reponse_a" to null,
                "donnees" to null,
                "emis" to LectureStricteProtocole.ecrireDateUtc(now),
                "expire" to LectureStricteProtocole.ecrireDateUtc(now.plusSeconds(300)),
            ),
        )
        val sigOrig = Signature.getInstance("SHA256withECDSA").run {
            initSign(auteur.first.private)
            update(EnveloppeMessage.octetsMessage(corps))
            sign()
        }
        val saut = CanonicalJson.compact(
            linkedMapOf(
                "passerelle" to "passerelle-1",
                "organisation" to "organisation-a",
                "suivant" to "organisation-a/telephone-$destMachine",
                "horodatage" to LectureStricteProtocole.ecrireDateUtc(now),
            ),
        )
        val sigSaut = Signature.getInstance("SHA256withECDSA").run {
            initSign(passerelle.first.private)
            update(EnveloppeMessage.octetsSaut(corps, sigOrig, saut))
            sign()
        }
        return CanonicalJson.compact(
            linkedMapOf(
                "v" to 1,
                "corps" to corps,
                "signature" to linkedMapOf(
                    "cert_pem" to CertificateChainValidator.toPem(listOf(auteur.second)),
                    "sig" to Base64.getEncoder().encodeToString(sigOrig),
                ),
                "chemin" to listOf(
                    linkedMapOf(
                        "saut" to saut,
                        "cert_pem" to CertificateChainValidator.toPem(listOf(passerelle.second)),
                        "sig" to Base64.getEncoder().encodeToString(sigSaut),
                    ),
                ),
            ),
        ).toByteArray(Charsets.UTF_8)
    }

    @Test
    fun fichierRevocationsEtBoiteBloquesAuDemarrageSeDebloquentSansRelancer() {
        val now = Instant.now().truncatedTo(ChronoUnit.SECONDS)
        val caHl = TestPki("CA HL", "organisation-a")
        val caApp = TestPki("CA App", "organisation-a")
        val admin = emettreFeuille(caHl, "admin-organisation-a")
        val baseConf = ConfianceLocale.depuisJson(
            TestPki.confianceJsonPourTest("organisation-a", "zone-a", "claude@serveur-a", "standard", caApp.caCert, caHl.caCert),
        )

        val dir = tmpDir.newFolder("a117-deblocage")
        val fichierRev = File(dir, "agentbus-revocations.json").apply { mkdirs() }
        val magasin = MagasinRevocations(fichierRev)
        assertTrue("fichier révocations initialement bloqué doit signaler fichierAbime", magasin.fichierAbime)

        // Le bloqueur disparaît sans redémarrer l'application.
        assertTrue(fichierRev.delete())
        val doc = signerRevocation(admin, 1, now.minusSeconds(5))
        val res = magasin.recevoirLot(listOf(doc), baseConf, now)
        assertNull("A117 : après déblocage du fichier, l'écriture doit réussir sans relancer l'app : ${res.erreurEcriture}", res.erreurEcriture)
        assertFalse("l'alerte fichierAbime doit être levée après écriture d'un lot entier valide", magasin.fichierAbime)
        assertTrue("le fichier de révocations doit être réécrit sur disque", fichierRev.isFile)

        // Même scénario pour la boîte persistante.
        val fichierBoite = File(dir, "agentbus-boite.json").apply { mkdirs() }
        val boite = BoiteEtAntiRejeu(fichierBoite)
        assertTrue(fichierBoite.delete())
        val msg = BusMessage(
            id = "msg-debloque",
            from = "agent@mob-autre",
            to = "agent@mob-1",
            text = "bonjour",
            thread = null,
            replyTo = null,
            data = null,
            sentAt = LectureStricteProtocole.ecrireDateUtc(now),
            senderAccount = "telephone-mob-autre",
            receivedAt = LectureStricteProtocole.ecrireDateUtc(now),
            organisation = "organisation-a",
            zoneOrigine = "zone-a",
            zoneDestination = "zone-a",
        )
        boite.enregistrerMessageEtRejeu(msg, now.plusSeconds(300), now)
        assertTrue("la boîte doit être réécrite sur disque après déblocage", fichierBoite.isFile)
    }

    @Test
    fun messageBienEcritNeRemetPasDelaiA5sTantQueRevocationsEchouent() {
        val now = Instant.now().truncatedTo(ChronoUnit.SECONDS)
        val caHl = TestPki("CA HL", "organisation-a")
        val caApp = TestPki("CA App", "organisation-a")
        val admin = emettreFeuille(caHl, "admin-organisation-a")
        val gw = emettreFeuille(caHl, "passerelle-1")
        val auteur = emettreFeuille(caApp, "telephone-mob-autre", "principal")
        val machine = "mob-a117"
        val zone = MaZone(
            zoneId = "zone-a",
            nomZone = "Zone A",
            organisationId = "organisation-a",
            nomOrganisation = "Org A",
            caPem = CertificateChainValidator.toPem(listOf(caApp.caCert)),
            caSha256 = CertificateChainValidator.sha256Certificat(caApp.caCert),
            identiteMachine = machine,
            serveurInscriptionUrl = "https://join.exemple.org:8443",
            groupe = RattachementGroupe("principal", TypeControleur.PRINCIPAL, "claude@serveur-a"),
            criticite = NiveauCriticite.STANDARD,
            acces = listOf(AccesPasserelle("127.0.0.1", 8883)),
            inscritLe = now.toString(),
            confianceJson = TestPki.confianceJsonPourTest("organisation-a", "zone-a", "claude@serveur-a", "standard", caApp.caCert, caHl.caCert),
        )
        val dir = tmpDir.newFolder("a117-delai")
        val fichierBoite = File(dir, "agentbus-boite.json")
        val fichierRev = File(dir, "agentbus-revocations.json")
        val bloqueurRevTmp = File(dir, "${fichierRev.name}.tmp").apply {
            mkdirs()
            File(this, "occupant").writeText("bloque")
        }

        val etats = CopyOnWriteArrayList<BusState>()
        val client = BusClient(
            ca = caApp.caCert,
            identiteMachine = machine,
            instance = "inst-a117",
            listener = { etats += it },
            candidates = { emptyList() },
            internet = { InternetAvailability.Unavailable("test") },
            zone = zone,
            boitePersistante = BoiteEtAntiRejeu(fichierBoite),
            magasinRevocations = MagasinRevocations(fichierRev),
        )
        fun attacherFauxClient() {
            val fake = Proxy.newProxyInstance(
                Mqtt5AsyncClient::class.java.classLoader,
                arrayOf(Mqtt5AsyncClient::class.java),
            ) { _, m, _ ->
                when (m.name) {
                    "getState" -> MqttClientState.CONNECTED
                    "disconnect" -> CompletableFuture.completedFuture(null)
                    else -> null
                }
            } as Mqtt5AsyncClient
            client.attacherClientPourTest(fake)
        }
        val topicDescente = "federation/v1/descente/OU=principal,CN=${zone.cnCertificat}"
        fun pub(charge: ByteArray): Mqtt5Publish = Proxy.newProxyInstance(
            Mqtt5Publish::class.java.classLoader,
            arrayOf(Mqtt5Publish::class.java),
        ) { _, m, _ ->
            when (m.name) {
                "getTopic" -> MqttTopic.of(topicDescente)
                "getPayloadAsBytes" -> charge
                else -> null
            }
        } as Mqtt5Publish

        try {
            // 1er échec révocations -> 5 s ; 2e échec -> 10 s
            for ((v, attendu) in listOf(1 to "5 s", 2 to "10 s")) {
                attacherFauxClient()
                val charge = CanonicalJson.compact(linkedMapOf("v" to 1, "revocations" to listOf(signerRevocation(admin, v, now.minusSeconds(10))))).toByteArray(Charsets.UTF_8)
                etats.clear()
                client.traiterPublicationPourTest(pub(charge), "organisation-a/passerelle-1")
                Thread.sleep(80L)
                assertTrue("attendu '$attendu' dans ${etats.map { it.connection }}", etats.any { it.connection.contains(attendu) })
            }

            // Entre-temps, un message ordinaire s'écrit parfaitement dans la boîte : NE DOIT PAS remettre le délai à 5 s !
            val env = signerEnveloppe(auteur, gw, now, "msg-a117-ok", machine)
            client.traiterPublicationPourTest(pub(env), "organisation-a/passerelle-1")

            // 3e échec révocations : le délai doit continuer à 20 s (pas retomber à 5 s !).
            attacherFauxClient()
            val charge3 = CanonicalJson.compact(linkedMapOf("v" to 1, "revocations" to listOf(signerRevocation(admin, 3, now.minusSeconds(5))))).toByteArray(Charsets.UTF_8)
            etats.clear()
            client.traiterPublicationPourTest(pub(charge3), "organisation-a/passerelle-1")
            Thread.sleep(80L)
            assertTrue(
                "A117 : un message bien écrit ne doit pas remettre le délai de révocations à 5 s ; attendu '20 s', observé ${etats.map { it.connection }}",
                etats.any { it.connection.contains("20 s") },
            )

            // Débloquer, mais envoyer un lot PARTIEL (1 liste valide + 1 liste invalide) : le délai ne doit pas être remis à 5 s.
            bloqueurRevTmp.deleteRecursively()
            val chargePartiel = CanonicalJson.compact(
                linkedMapOf("v" to 1, "revocations" to listOf(signerRevocation(admin, 4, now.minusSeconds(3)), "{\"invalide\":true}")),
            ).toByteArray(Charsets.UTF_8)
            client.traiterPublicationPourTest(pub(chargePartiel), "organisation-a/passerelle-1")

            // Rebloquer : le délai doit continuer à 40 s.
            bloqueurRevTmp.mkdirs()
            File(bloqueurRevTmp, "occupant").writeText("bloque")
            attacherFauxClient()
            val charge5 = CanonicalJson.compact(linkedMapOf("v" to 1, "revocations" to listOf(signerRevocation(admin, 5, now.minusSeconds(2))))).toByteArray(Charsets.UTF_8)
            etats.clear()
            client.traiterPublicationPourTest(pub(charge5), "organisation-a/passerelle-1")
            Thread.sleep(80L)
            assertTrue(
                "A117 : un lot partiel (avec liste écartée) ne doit pas remettre le délai à 5 s ; attendu '40 s', observé ${etats.map { it.connection }}",
                etats.any { it.connection.contains("40 s") },
            )

            // Débloquer et réussir un lot ENTIER : le délai revient à 5 s.
            bloqueurRevTmp.deleteRecursively()
            val chargeComplet = CanonicalJson.compact(linkedMapOf("v" to 1, "revocations" to listOf(signerRevocation(admin, 6, now.minusSeconds(1))))).toByteArray(Charsets.UTF_8)
            client.traiterPublicationPourTest(pub(chargeComplet), "organisation-a/passerelle-1")

            bloqueurRevTmp.mkdirs()
            File(bloqueurRevTmp, "occupant").writeText("bloque")
            attacherFauxClient()
            val charge7 = CanonicalJson.compact(linkedMapOf("v" to 1, "revocations" to listOf(signerRevocation(admin, 7, now)))).toByteArray(Charsets.UTF_8)
            etats.clear()
            client.traiterPublicationPourTest(pub(charge7), "organisation-a/passerelle-1")
            Thread.sleep(80L)
            assertTrue(
                "après un lot entier réussi, le délai doit repartir à '5 s', observé ${etats.map { it.connection }}",
                etats.any { it.connection.contains("5 s") },
            )
        } finally {
            bloqueurRevTmp.deleteRecursively()
            client.disconnectAndWait(1_000L)
        }
    }
}
