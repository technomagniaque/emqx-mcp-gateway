package ca.technomagniaque.agentbus.federation

import ca.technomagniaque.agentbus.bus.BusMessage
import ca.technomagniaque.agentbus.bus.CanonicalJson
import ca.technomagniaque.agentbus.crypto.CertificateChainValidator
import ca.technomagniaque.agentbus.mqtt.BusClient
import ca.technomagniaque.agentbus.mqtt.InternetAvailability
import ca.technomagniaque.agentbus.tls.TestPki
import com.hivemq.client.mqtt.MqttClientState
import com.hivemq.client.mqtt.datatypes.MqttTopic
import com.hivemq.client.mqtt.mqtt5.Mqtt5AsyncClient
import com.hivemq.client.mqtt.mqtt5.message.publish.Mqtt5Publish
import com.hivemq.client.mqtt.mqtt5.message.publish.Mqtt5PublishBuilder
import com.hivemq.client.mqtt.mqtt5.message.publish.Mqtt5PublishResult
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.asn1.x509.BasicConstraints
import org.bouncycastle.asn1.x509.ExtendedKeyUsage
import org.bouncycastle.asn1.x509.Extension
import org.bouncycastle.asn1.x509.KeyPurposeId
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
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
import java.time.Clock
import java.time.Instant
import java.time.ZoneOffset
import java.time.temporal.ChronoUnit
import java.util.Base64
import java.util.Date
import java.util.Optional
import java.util.concurrent.CompletableFuture
import java.util.concurrent.atomic.AtomicInteger

class BoiteAvantRejeuA106Test {

    @get:Rule
    val tmpDir = TemporaryFolder()

    private fun emettreFeuille(pki: TestPki, cn: String, ou: String? = null): Pair<KeyPair, X509Certificate> {
        val kp = TestPki.ecKeyPair()
        val now = System.currentTimeMillis()
        val sujet = if (ou != null) X500Name("CN=$cn, OU=$ou") else X500Name("CN=$cn")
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

    private fun signerEnveloppe(
        auteur: Pair<KeyPair, X509Certificate>,
        passerelle: Pair<KeyPair, X509Certificate>,
        now: Instant,
        id: String,
        destMachine: String,
    ): String {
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
                "texte" to "contenu attendu $id",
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
        )
    }

    private fun fauxPublish(topicStr: String, payloadBytes: ByteArray, acks: AtomicInteger): Mqtt5Publish =
        Proxy.newProxyInstance(
            Mqtt5Publish::class.java.classLoader,
            arrayOf(Mqtt5Publish::class.java),
        ) { _, method, _ ->
            when (method.name) {
                "getTopic" -> MqttTopic.of(topicStr)
                "getPayloadAsBytes" -> payloadBytes
                "acknowledge" -> {
                    acks.incrementAndGet()
                    null
                }
                else -> null
            }
        } as Mqtt5Publish

    private fun fauxClient(
        publications: MutableList<Pair<String, String>>,
        onDisconnect: (() -> Unit)? = null,
    ): Mqtt5AsyncClient {
        val fakeResult = Proxy.newProxyInstance(
            Mqtt5PublishResult::class.java.classLoader,
            arrayOf(Mqtt5PublishResult::class.java),
        ) { _, m, _ -> if (m.name == "getError") Optional.empty<Throwable>() else null } as Mqtt5PublishResult
        var curTopic = ""
        var curPayload = ByteArray(0)
        val fakeSend = Proxy.newProxyInstance(
            Mqtt5PublishBuilder.Send.Complete::class.java.classLoader,
            arrayOf(Mqtt5PublishBuilder.Send.Complete::class.java),
        ) { proxy, m, args ->
            when (m.name) {
                "topic" -> { curTopic = args!![0].toString(); proxy }
                "payload" -> { curPayload = (args!![0] as ByteArray).copyOf(); proxy }
                "retain", "qos", "messageExpiryInterval" -> proxy
                "send" -> {
                    publications += curTopic to curPayload.toString(Charsets.UTF_8)
                    CompletableFuture.completedFuture(fakeResult)
                }
                else -> proxy
            }
        } as Mqtt5PublishBuilder.Send.Complete<*>
        return Proxy.newProxyInstance(
            Mqtt5AsyncClient::class.java.classLoader,
            arrayOf(Mqtt5AsyncClient::class.java),
        ) { _, m, _ ->
            when (m.name) {
                "publishWith" -> fakeSend
                "getState" -> MqttClientState.CONNECTED
                "disconnect" -> {
                    onDisconnect?.invoke()
                    CompletableFuture.completedFuture(null)
                }
                else -> null
            }
        } as Mqtt5AsyncClient
    }

    private fun messageSimple(id: String, expire: Instant, texte: String = "msg $id") = BusMessage(
        id = id,
        from = "agent@mob-autre",
        to = "agent@mob-a106",
        text = texte,
        thread = null,
        replyTo = null,
        data = null,
        sentAt = LectureStricteProtocole.ecrireDateUtc(expire.minusSeconds(300)),
        senderAccount = "organisation-a/passerelle-1",
        signaturePresente = true,
        signatureVerifiee = true,
        receivedAt = LectureStricteProtocole.ecrireDateUtc(expire.minusSeconds(299)),
        organisation = "organisation-a",
        zoneOrigine = "zone-a",
        zoneDestination = "zone-a",
        cheminSauts = 1,
        expireEpochSec = expire.epochSecond,
    )

    @Test
    fun a106a_ecritureBoiteEchoueUneFois_aucuneCleEnMemoireEtRenvoiLivrePuisPris() {
        val now = Instant.now().truncatedTo(ChronoUnit.SECONDS)
        val caApp = TestPki("CA App", "organisation-a")
        val caHl = TestPki("CA HL", "organisation-a")
        val passerelle = emettreFeuille(caHl, "passerelle-1")
        val auteur = emettreFeuille(caApp, "telephone-mob-autre", "principal")
        val zone = MaZone(
            zoneId = "zone-a",
            nomZone = "Zone A",
            organisationId = "organisation-a",
            nomOrganisation = "Org A",
            caPem = CertificateChainValidator.toPem(listOf(caApp.caCert)),
            caSha256 = CertificateChainValidator.sha256Certificat(caApp.caCert),
            identiteMachine = "mob-a106",
            serveurInscriptionUrl = "https://join.exemple.org:8443",
            groupe = RattachementGroupe("principal", TypeControleur.PRINCIPAL, "claude@serveur-a"),
            criticite = NiveauCriticite.STANDARD,
            acces = listOf(AccesPasserelle("127.0.0.1", 8883)),
            inscritLe = now.toString(),
            confianceJson = TestPki.confianceJsonPourTest("organisation-a", "zone-a", "claude@serveur-a", "standard", caApp.caCert, caHl.caCert),
        )

        val dir = tmpDir.newFolder("a106a")
        val fichierBoite = File(dir, "agentbus-boite-et-rejeu.json")
        val magasin = MagasinFixture(fichierBoite, Clock.fixed(now, ZoneOffset.UTC)).boite
        val publications = mutableListOf<Pair<String, String>>()
        val client = BusClient(
            ca = zone.caCertificate(),
            identiteMachine = zone.identiteMachine,
            instance = "i-a106",
            listener = {},
            candidates = { emptyList() },
            internet = { InternetAvailability.Unavailable("test") },
            zone = zone,
            antiRejeu = magasin.registre,
            boitePersistante = magasin,
            clock = Clock.fixed(now, ZoneOffset.UTC),
        )
        val fermeture1 = java.util.concurrent.CountDownLatch(1)
        client.attacherClientPourTest(fauxClient(publications) { fermeture1.countDown() })

        val idMsg = "msg-a106-a1"
        val env = signerEnveloppe(auteur, passerelle, now, idMsg, zone.identiteMachine).toByteArray(Charsets.UTF_8)
        val topicDescente = "federation/v1/descente/OU=principal,CN=${zone.cnCertificat}"

        // 1) Bloquer uniquement l'écriture de la boîte (.tmp), tandis que l'anti-rejeu (.rejeu) réussirait.
        val bloqueurBoiteTmp = File(dir, "${fichierBoite.name}.tmp").apply {
            mkdirs()
            File(this, "occupant").writeText("plein")
        }
        val acks1 = AtomicInteger(0)
        client.traiterPublicationPourTest(fauxPublish(topicDescente, env, acks1), "organisation-a/passerelle-1")

        assertEquals("aucun PUBACK si la boîte n'est pas écrite", 0, acks1.get())
        assertTrue("aucun pris si la boîte n'est pas écrite", publications.isEmpty())
        assertTrue("boîte encore vide", client.chargerInboxPourTest().isEmpty())
        assertEquals("aucune clé ne doit être retenue en mémoire si la boîte n'est pas écrite", 0, magasin.registre.tailleActuelle())
        assertEquals("aucune clé ne doit être écrite dans le fichier anti-rejeu", false, File(dir, "${fichierBoite.name}.rejeu").exists())

        // 2) Attendre la fermeture propre provoquée par stockage_indisponible, lever le blocage et simuler la reconnexion :
        // sur le même magasin, le message représenté est livré, puis pris et PUBACK.
        assertTrue("fermeture propre attendue après stockage_indisponible", fermeture1.await(3, java.util.concurrent.TimeUnit.SECONDS))
        bloqueurBoiteTmp.deleteRecursively()
        client.attacherClientPourTest(fauxClient(publications))
        val acks2 = AtomicInteger(0)
        client.traiterPublicationPourTest(fauxPublish(topicDescente, env, acks2), "organisation-a/passerelle-1")

        assertEquals("le message représenté doit être livré dans la boîte", 1, client.chargerInboxPourTest().size)
        assertEquals(idMsg, client.chargerInboxPourTest().first().id)
        assertEquals("PUBACK attendu après livraison", 1, acks2.get())
        assertTrue(
            "un accusé pris pour le message livré doit partir : $publications",
            publications.any { it.second.contains("\"pris\":[\"organisation-a/zone-a/$idMsg\"]") },
        )
    }

    @Test
    fun a106b_arretEntreLesDeuxEcritures_redemarrageConserveMessageUniqueEtRejetteRenvoi() {
        val now = Instant.parse("2026-12-30T12:00:00Z")
        val expire = now.plusSeconds(300)
        val dir = tmpDir.newFolder("a106b")
        val fichierBoite = File(dir, "agentbus-boite-et-rejeu.json")
        val magasin1 = BoiteEtAntiRejeu(fichierDisque = fichierBoite, clock = Clock.fixed(now, ZoneOffset.UTC))

        // Simule l'arrêt exactement entre les deux écritures : boîte inscriptible, anti-rejeu (.rejeu.tmp) bloqué.
        val bloqueurRejeuTmp = File(dir, "${fichierBoite.name}.rejeu.tmp").apply {
            mkdirs()
            File(this, "occupant").writeText("coupure")
        }
        val err = assertThrows(ErreurFederationProtocole::class.java) {
            magasin1.enregistrerMessageEtRejeu(messageSimple("msg-a106-b1", expire), expire, now)
        }
        assertEquals("stockage_indisponible", err.code)
        assertTrue("la boîte doit déjà être écrite sur disque avant l'anti-rejeu", fichierBoite.isFile)
        bloqueurRejeuTmp.deleteRecursively()

        // Redémarrage sur les mêmes fichiers : le message est là une seule fois et son renvoi est jugé rejeu.
        val magasin2 = BoiteEtAntiRejeu(fichierDisque = fichierBoite, clock = Clock.fixed(now.plusSeconds(5), ZoneOffset.UTC))
        assertEquals("le message doit être présent une seule fois après redémarrage", 1, magasin2.messages().size)
        assertEquals("msg-a106-b1", magasin2.messages().first().id)

        val errRejeu = assertThrows(ErreurFederationProtocole::class.java) {
            magasin2.enregistrerMessageEtRejeu(messageSimple("msg-a106-b1", expire), expire, now.plusSeconds(5))
        }
        assertEquals("rejeu", errRejeu.code)
        assertEquals("aucun doublon dans la boîte après renvoi", 1, magasin2.messages().size)
    }

    @Test
    fun messageDejaDansBoiteApresPurgeRejeu_nEntrePasDeuxFois() {
        val now = Instant.parse("2026-12-30T12:00:00Z")
        val expire = now.plusSeconds(60)
        val dir = tmpDir.newFolder("a106-dedup")
        val fichierBoite = File(dir, "agentbus-boite-et-rejeu.json")
        val magasin = BoiteEtAntiRejeu(fichierDisque = fichierBoite, clock = Clock.fixed(now, ZoneOffset.UTC))

        magasin.enregistrerMessageEtRejeu(messageSimple("msg-dedup", expire, "initial"), expire, now)
        assertEquals(1, magasin.messages().size)

        // Après expiration + tolérance (120 s), l'anti-rejeu a purgé la clé mais la boîte contient encore le message.
        val plusTard = expire.plusSeconds(LectureStricteProtocole.TOLERANCE_HORLOGE_S + 10)
        magasin.enregistrerMessageEtRejeu(messageSimple("msg-dedup", plusTard.plusSeconds(300), "renvoi"), plusTard.plusSeconds(300), plusTard)
        assertEquals("un message déjà dans la boîte ne doit pas y entrer deux fois", 1, magasin.messages().size)
    }

    private class MagasinFixture(fichier: File, clock: Clock) {
        val boite = BoiteEtAntiRejeu(fichierDisque = fichier, clock = clock)
    }
}
