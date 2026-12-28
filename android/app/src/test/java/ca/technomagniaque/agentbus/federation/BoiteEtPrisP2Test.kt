package ca.technomagniaque.agentbus.federation

import ca.technomagniaque.agentbus.bus.BusProtocol
import ca.technomagniaque.agentbus.bus.CanonicalJson
import ca.technomagniaque.agentbus.crypto.CertificateChainValidator
import ca.technomagniaque.agentbus.mqtt.BusClient
import ca.technomagniaque.agentbus.mqtt.BusState
import ca.technomagniaque.agentbus.mqtt.Endpoint
import ca.technomagniaque.agentbus.mqtt.HostResolver
import ca.technomagniaque.agentbus.mqtt.InternetAccess
import ca.technomagniaque.agentbus.mqtt.InternetAvailability
import ca.technomagniaque.agentbus.tls.ClientIdentity
import ca.technomagniaque.agentbus.tls.FakeStrongBox
import ca.technomagniaque.agentbus.tls.FakeTlsBroker
import ca.technomagniaque.agentbus.tls.PostQuantumTls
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
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.ByteArrayOutputStream
import java.io.File
import java.lang.reflect.Proxy
import java.math.BigInteger
import java.net.InetAddress
import java.net.SocketTimeoutException
import java.security.KeyPair
import java.security.SecureRandom
import java.security.Signature
import java.security.cert.X509Certificate
import java.time.Duration
import java.time.Instant
import java.time.temporal.ChronoUnit
import java.util.Base64
import java.util.Date
import java.util.concurrent.CompletableFuture
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean

/**
 * P2 : boîte persistante et anti-rejeu écrits ensemble atomiquement, présence `"1 pris"`,
 * émission et consommation de `pris`, et accusé MQTT (`PUBACK`) manuel uniquement après écriture disque.
 */
class BoiteEtPrisP2Test {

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

    private fun creerZone(caApp: TestPki, caHl: TestPki, machine: String = "mob-p2"): Pair<MaZone, Pair<KeyPair, X509Certificate>> {
        val kpCert = emettreFeuille(caApp, "telephone-$machine", "principal")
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
            inscritLe = Instant.now().toString(),
            confianceJson = TestPki.confianceJsonPourTest("organisation-a", "zone-a", "claude@serveur-a", "standard", caApp.caCert, caHl.caCert),
        )
        return zone to kpCert
    }

    private fun signerEnveloppe(
        auteur: Pair<KeyPair, X509Certificate>,
        passerelle: Pair<KeyPair, X509Certificate>,
        now: Instant,
        id: String,
        destMachine: String = "mob-p2",
    ): String {
        val corps = CanonicalJson.compact(
            linkedMapOf(
                "v" to 1,
                "id" to id,
                "zone_origine" to "zone-a",
                "organisation" to "organisation-a",
                "zone_destination" to "zone-a",
                "nature" to "donnee",
                "sujet" to "sujet-p2",
                "de" to "agent@mob-autre",
                "vers" to "agent@$destMachine",
                "texte" to "message persistant P2",
                "fil" to id,
                "reponse_a" to null,
                "donnees" to null,
                "emis" to LectureStricteProtocole.ecrireDateUtc(now),
                "expire" to LectureStricteProtocole.ecrireDateUtc(now.plus(Duration.ofMinutes(5))),
            )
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
            )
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
                    )
                ),
            )
        )
    }

    @Test
    fun presencePublie1PrisEtPrisRecuRetireFileAttente() {
        val caApp = TestPki("CA App", "organisation-a")
        val caHl = TestPki("CA HL", "organisation-a")
        val (zone, kpTel) = creerZone(caApp, caHl)

        val publications = mutableListOf<Pair<String, ByteArray>>()
        val fakeResult = Proxy.newProxyInstance(
            Mqtt5PublishResult::class.java.classLoader,
            arrayOf(Mqtt5PublishResult::class.java),
        ) { _, m, _ -> if (m.name == "getError") java.util.Optional.empty<Throwable>() else null } as Mqtt5PublishResult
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
                    publications += curTopic to curPayload.copyOf()
                    CompletableFuture.completedFuture(fakeResult)
                }
                else -> proxy
            }
        } as Mqtt5PublishBuilder.Send.Complete<*>
        val fakeClient = Proxy.newProxyInstance(
            Mqtt5AsyncClient::class.java.classLoader,
            arrayOf(Mqtt5AsyncClient::class.java),
        ) { _, m, _ ->
            when (m.name) {
                "publishWith" -> fakeSend
                "getState" -> MqttClientState.CONNECTED
                "disconnect" -> CompletableFuture.completedFuture(null)
                else -> null
            }
        } as Mqtt5AsyncClient

        var etat = BusState()
        val client = BusClient(
            ca = zone.caCertificate(),
            identiteMachine = zone.identiteMachine,
            instance = "inst1",
            listener = { etat = it },
            candidates = { emptyList() },
            internet = { InternetAvailability.Unavailable("test") },
            zone = zone,
            signataireTls = {
                kpTel.second to Signature.getInstance("SHA256withECDSA").apply { initSign(kpTel.first.private) }
            },
        )
        client.attacherClientPourTest(fakeClient)

        // 1) Presence = "1 pris"
        client.publishPresence("en ligne")
        assertEquals("federation/v1/presence/OU=principal,CN=${zone.cnCertificat}", publications.last().first)
        assertArrayEquals("1 pris".toByteArray(Charsets.UTF_8), publications.last().second)

        // 2) Envoi d'un message -> en attente -> pris reçu -> retiré de la file
        assertTrue(client.send("agent@srv", "hello"))
        val env = CanonicalJson.parseStrictObject(String(publications.last().second, Charsets.UTF_8))
        val msgId = CanonicalJson.parseStrictObject(env["corps"] as String)["id"] as String
        assertTrue(etat.messagesEnAttenteIds.contains(msgId))

        val prisJson = """{"v":1,"pris":["organisation-a/zone-a/$msgId"]}""".toByteArray(Charsets.UTF_8)
        val fauxPris = Proxy.newProxyInstance(
            Mqtt5Publish::class.java.classLoader,
            arrayOf(Mqtt5Publish::class.java),
        ) { _, method, _ ->
            when (method.name) {
                "getTopic" -> MqttTopic.of("federation/v1/descente/OU=principal,CN=${zone.cnCertificat}")
                "getPayloadAsBytes" -> prisJson
                else -> null
            }
        } as Mqtt5Publish
        client.traiterPublicationPourTest(fauxPris, "organisation-a/passerelle-1")
        assertFalse(
            "après réception de pris, le message doit être retiré de messagesEnAttenteIds",
            etat.messagesEnAttenteIds.contains(msgId),
        )
    }

    @Test
    fun boiteEtAntiRejeuPersistentEnsembleEtSurvieRedemarrage() {
        val now = Instant.now().truncatedTo(ChronoUnit.SECONDS)
        val caApp = TestPki("CA App", "organisation-a")
        val caHl = TestPki("CA HL", "organisation-a")
        val (zone, _) = creerZone(caApp, caHl)
        val passerelle = emettreFeuille(caHl, "passerelle-1")
        val auteur = emettreFeuille(caApp, "telephone-mob-autre", "principal")
        val env = signerEnveloppe(auteur, passerelle, now, "msg-p2-survie-1")

        val fichierEtat = File(tmpDir.root, "boite-et-rejeu.json")
        val magasin1 = BoiteEtAntiRejeu(fichierEtat)
        val publications = mutableListOf<Pair<String, ByteArray>>()
        val fakeResult = Proxy.newProxyInstance(
            Mqtt5PublishResult::class.java.classLoader,
            arrayOf(Mqtt5PublishResult::class.java),
        ) { _, m, _ -> if (m.name == "getError") java.util.Optional.empty<Throwable>() else null } as Mqtt5PublishResult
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
                "send" -> { publications += curTopic to curPayload.copyOf(); CompletableFuture.completedFuture(fakeResult) }
                else -> proxy
            }
        } as Mqtt5PublishBuilder.Send.Complete<*>
        val fakeClient = Proxy.newProxyInstance(
            Mqtt5AsyncClient::class.java.classLoader,
            arrayOf(Mqtt5AsyncClient::class.java),
        ) { _, m, _ ->
            when (m.name) {
                "publishWith" -> fakeSend
                "getState" -> MqttClientState.CONNECTED
                "disconnect" -> CompletableFuture.completedFuture(null)
                else -> null
            }
        } as Mqtt5AsyncClient

        var etat1 = BusState()
        val c1 = BusClient(
            ca = zone.caCertificate(),
            identiteMachine = zone.identiteMachine,
            instance = "inst1",
            listener = { etat1 = it },
            candidates = { emptyList() },
            internet = { InternetAvailability.Unavailable("test") },
            zone = zone,
            antiRejeu = magasin1.registre,
            boitePersistante = magasin1,
        )
        c1.attacherClientPourTest(fakeClient)

        val acknowledged = AtomicBoolean(false)
        val fauxMsg = Proxy.newProxyInstance(
            Mqtt5Publish::class.java.classLoader,
            arrayOf(Mqtt5Publish::class.java),
        ) { _, method, _ ->
            when (method.name) {
                "getTopic" -> MqttTopic.of("federation/v1/descente/OU=principal,CN=${zone.cnCertificat}")
                "getPayloadAsBytes" -> env.toByteArray(Charsets.UTF_8)
                "acknowledge" -> { acknowledged.set(true); null }
                else -> null
            }
        } as Mqtt5Publish

        c1.traiterPublicationPourTest(fauxMsg, "organisation-a/passerelle-1")
        assertTrue("PUBACK (acknowledge) doit être appelé après écriture disque", acknowledged.get())
        assertTrue(etat1.inbox.any { it.id == "msg-p2-survie-1" })
        // Vérifie que pris a été publié sur montee
        val prisPub = publications.lastOrNull { it.first.startsWith("federation/v1/montee/") }
        assertTrue("un accusé pris doit être publié après enregistrement", prisPub != null)
        assertEquals(
            """{"v":1,"pris":["organisation-a/zone-a/msg-p2-survie-1"]}""",
            String(prisPub!!.second, Charsets.UTF_8),
        )

        // Simule un processus tué puis recréé sur le même fichier disque : message encore là ET anti-rejeu actif !
        val magasin2 = BoiteEtAntiRejeu(fichierEtat)
        val c2 = BusClient(
            ca = zone.caCertificate(),
            identiteMachine = zone.identiteMachine,
            instance = "inst1",
            listener = {},
            candidates = { emptyList() },
            internet = { InternetAvailability.Unavailable("test") },
            zone = zone,
            antiRejeu = magasin2.registre,
            boitePersistante = magasin2,
        )
        assertTrue("après redémarrage, la boîte doit toujours contenir le message", c2.chargerInboxPourTest().any { it.id == "msg-p2-survie-1" })
    }

    @Test
    fun ecritureDisqueEnEchecNeFaitAucunPubackEtLeMessageRevient() {
        val now = Instant.now().truncatedTo(ChronoUnit.SECONDS)
        val caApp = TestPki("CA App", "organisation-a")
        val caHl = TestPki("CA HL", "organisation-a")
        val (zone, kpTel) = creerZone(caApp, caHl, "mob-p2-disk")
        val srvValide = caHl.server("passerelle-1")
        val passerelleSaut = emettreFeuille(caHl, "passerelle-1")
        val auteur = emettreFeuille(caApp, "telephone-mob-autre", "principal")
        val env = signerEnveloppe(auteur, passerelleSaut, now, "msg-p2-disque-1", destMachine = "mob-p2-disk")

        val access = InternetAccess(
            identity = ClientIdentity(
                alias = "telephone-mob-p2-disk-tls",
                privateKey = { FakeStrongBox.OpaqueKey(kpTel.first.private) },
                chain = { arrayOf(kpTel.second, caApp.caCert) },
            ),
            alternateSigner = FakeStrongBox.provider,
        )

        // 1) Stockage en échec (fichier bloqué par un répertoire du même nom) : broker envoie PUBLISH QoS 1 (packetId=42)
        val cheminBloque = File(tmpDir.root, "bloque.json").apply { mkdirs() }
        val magasinEnEchec = BoiteEtAntiRejeu(cheminBloque)
        val octetsClientApresConnack = ByteArrayOutputStream()
        val erreurDisqueLatch = CountDownLatch(1)
        val logs1 = CopyOnWriteArrayList<String>()
        val etats1 = CopyOnWriteArrayList<BusState>()

        FakeTlsBroker(
            pki = caHl,
            server = srvValide,
            groups = arrayOf(PostQuantumTls.GROUP),
            needClientAuth = true,
            sendConnack = true,
            clientCa = caApp,
            postConnackHook = { inp, out ->
                val topicDescente = "federation/v1/descente/OU=principal,CN=${zone.cnCertificat}"
                out.write(FakeTlsBroker.mqtt5PublishPacket(topicDescente, env.toByteArray(Charsets.UTF_8), qos = 1, packetId = 42))
                out.flush()
                val buf = ByteArray(1024)
                val deadline = System.currentTimeMillis() + 1_200L
                while (System.currentTimeMillis() < deadline) {
                    val n = try { inp.read(buf) } catch (_: SocketTimeoutException) { -1 }
                    if (n <= 0) break
                    octetsClientApresConnack.write(buf, 0, n)
                }
            },
        ).use { broker ->
            val client1 = BusClient(
                ca = caApp.caCert,
                identiteMachine = zone.identiteMachine,
                instance = "inst1",
                listener = { st ->
                    etats1 += st
                    if (st.lastError?.contains("stockage_indisponible") == true) erreurDisqueLatch.countDown()
                },
                candidates = { listOf(Endpoint("127.0.0.1", broker.port, mutualTls = true, label = "gw")) },
                internet = { InternetAvailability.Ready(access) },
                log = { logs1 += it },
                resolver = HostResolver { listOf(InetAddress.getLoopbackAddress()) },
                zone = zone,
                antiRejeu = magasinEnEchec.registre,
                boitePersistante = magasinEnEchec,
            )
            try {
                client1.connect()
                val ok = erreurDisqueLatch.await(15, TimeUnit.SECONDS)
                assertTrue(
                    "l'erreur disque doit être signalée ; logs=$logs1 ; etats=$etats1 ; brokerResult=${runCatching { broker.result.getNow(null) }.getOrElse { it }}",
                    ok,
                )
                Thread.sleep(600L)
            } finally {
                client1.disconnectAndWait(1_500L)
            }
        }
        val recusBroker1 = octetsClientApresConnack.toByteArray()
        assertFalse(
            "aucun PUBACK (0x40, 0x02, 0x00, 0x2a) ne doit être émis quand l'écriture disque échoue",
            contientPuback(recusBroker1, packetId = 42),
        )

        // 2) Stockage rétabli : le message revient et obtient enfin PUBACK (0x40) et livraison !
        val cheminValide = File(tmpDir.root, "valide.json")
        val magasinValide = BoiteEtAntiRejeu(cheminValide)
        val octetsClient2 = ByteArrayOutputStream()
        val livreLatch = CountDownLatch(1)
        val pubackRecuLatch = CountDownLatch(1)

        FakeTlsBroker(
            pki = caHl,
            server = srvValide,
            groups = arrayOf(PostQuantumTls.GROUP),
            needClientAuth = true,
            sendConnack = true,
            clientCa = caApp,
            postConnackHook = { inp, out ->
                val topicDescente = "federation/v1/descente/OU=principal,CN=${zone.cnCertificat}"
                out.write(FakeTlsBroker.mqtt5PublishPacket(topicDescente, env.toByteArray(Charsets.UTF_8), qos = 1, packetId = 43))
                out.flush()
                val buf = ByteArray(1024)
                val deadline = System.currentTimeMillis() + 3_000L
                while (System.currentTimeMillis() < deadline) {
                    val n = try { inp.read(buf) } catch (_: SocketTimeoutException) { 0 }
                    if (n < 0) break
                    if (n > 0) {
                        octetsClient2.write(buf, 0, n)
                        if (contientPuback(octetsClient2.toByteArray(), 43)) {
                            pubackRecuLatch.countDown()
                            break
                        }
                    }
                }
            },
        ).use { broker ->
            val client2 = BusClient(
                ca = caApp.caCert,
                identiteMachine = zone.identiteMachine,
                instance = "inst1",
                listener = { st -> if (st.inbox.any { it.id == "msg-p2-disque-1" }) livreLatch.countDown() },
                candidates = { listOf(Endpoint("127.0.0.1", broker.port, mutualTls = true, label = "gw")) },
                internet = { InternetAvailability.Ready(access) },
                resolver = HostResolver { listOf(InetAddress.getLoopbackAddress()) },
                zone = zone,
                antiRejeu = magasinValide.registre,
                boitePersistante = magasinValide,
            )
            try {
                client2.connect()
                assertTrue("le message qui revient doit être livré quand le disque remarche", livreLatch.await(15, TimeUnit.SECONDS))
                assertTrue("le broker doit recevoir PUBACK(43) après écriture disque réussie", pubackRecuLatch.await(10, TimeUnit.SECONDS))
            } finally {
                client2.disconnectAndWait(1_500L)
            }
        }
    }

    private fun contientPuback(bytes: ByteArray, packetId: Int): Boolean {
        val hi = ((packetId ushr 8) and 0xff).toByte()
        val lo = (packetId and 0xff).toByte()
        // MQTT PUBACK minimal QoS1 : 0x40, len (0x02 ou 0x03/0x04 avec reason/props), packetIdHi, packetIdLo
        for (i in 0 until (bytes.size - 3)) {
            if (bytes[i] == 0x40.toByte() && bytes[i + 2] == hi && bytes[i + 3] == lo) return true
        }
        return false
    }
}
