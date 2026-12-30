package ca.technomagniaque.agentbus.mqtt

import ca.technomagniaque.agentbus.bus.CanonicalJson
import ca.technomagniaque.agentbus.crypto.CertificateChainValidator
import ca.technomagniaque.agentbus.federation.AccesPasserelle
import ca.technomagniaque.agentbus.federation.BoiteEtAntiRejeu
import ca.technomagniaque.agentbus.federation.EnveloppeMessage
import ca.technomagniaque.agentbus.federation.LectureStricteProtocole
import ca.technomagniaque.agentbus.federation.MaZone
import ca.technomagniaque.agentbus.federation.MagasinRevocations
import ca.technomagniaque.agentbus.federation.NiveauCriticite
import ca.technomagniaque.agentbus.federation.RattachementGroupe
import ca.technomagniaque.agentbus.federation.TypeControleur
import ca.technomagniaque.agentbus.tls.ClientIdentity
import ca.technomagniaque.agentbus.tls.FakeStrongBox
import ca.technomagniaque.agentbus.tls.FakeTlsBroker
import ca.technomagniaque.agentbus.tls.PostQuantumTls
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
import org.bouncycastle.jce.provider.BouncyCastleProvider
import org.bouncycastle.jsse.provider.BouncyCastleJsseProvider
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder
import org.bouncycastle.tls.crypto.impl.jcajce.JcaTlsCryptoProvider
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.Closeable
import java.io.File
import java.io.InputStream
import java.io.OutputStream
import java.lang.reflect.Proxy
import java.math.BigInteger
import java.net.InetAddress
import java.net.SocketTimeoutException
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
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong
import javax.net.ssl.KeyManagerFactory
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLServerSocket
import javax.net.ssl.SSLSocket
import javax.net.ssl.TrustManagerFactory

class ReconnexionStockageA107Test {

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

    private fun signerRevocation(
        admin: Pair<KeyPair, X509Certificate>,
        version: Int,
        now: Instant,
    ): String {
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

    private fun lirePaquetMqtt(inp: InputStream): Pair<Int, ByteArray>? {
        val first = try { inp.read() } catch (_: SocketTimeoutException) { return null }
        if (first < 0) return null
        var mult = 1
        var remLen = 0
        var digit: Int
        do {
            digit = try { inp.read() } catch (_: SocketTimeoutException) { return null }
            if (digit < 0) return null
            remLen += (digit and 0x7f) * mult
            mult *= 128
        } while ((digit and 0x80) != 0)
        val body = ByteArray(remLen)
        var off = 0
        while (off < remLen) {
            val n = try { inp.read(body, off, remLen - off) } catch (_: SocketTimeoutException) { return null }
            if (n < 0) return null
            off += n
        }
        return (first and 0xf0) to body
    }

    private fun ecrireSuback(out: OutputStream, subscribeBody: ByteArray) {
        val pid0 = subscribeBody[0]
        val pid1 = subscribeBody[1]
        out.write(byteArrayOf(0x90.toByte(), 0x04, pid0, pid1, 0x00, 0x01))
        out.flush()
    }

    private fun ecrirePuback(out: OutputStream, publishBody: ByteArray) {
        out.write(byteArrayOf(0x40, 0x02, publishBody[publishBody.size - 2], publishBody[publishBody.size - 1]))
        out.flush()
    }

    private class BrokerMultiConn(
        pki: TestPki,
        server: TestPki.Issued,
        clientCa: TestPki,
        val onConn: (Int, InputStream, OutputStream) -> Unit,
    ) : Closeable {
        private val provider = BouncyCastleJsseProvider(false, JcaTlsCryptoProvider().setProvider(BouncyCastleProvider()))
        private val socket: SSLServerSocket
        private val ouvert = AtomicBoolean(true)
        private val compteur = AtomicInteger(0)
        val port: Int get() = socket.localPort

        init {
            val password = "test".toCharArray()
            val kmf = KeyManagerFactory.getInstance("PKIX", provider).apply { init(pki.keyStore(server, password), password) }
            val tmf = TrustManagerFactory.getInstance("PKIX", provider).apply { init(clientCa.trustStore()) }
            val ctx = SSLContext.getInstance("TLS", provider).apply { init(kmf.keyManagers, tmf.trustManagers, null) }
            socket = ctx.serverSocketFactory.createServerSocket(0, 4, InetAddress.getLoopbackAddress()) as SSLServerSocket
            Thread({
                while (ouvert.get()) {
                    val s = try {
                        socket.accept() as SSLSocket
                    } catch (_: Exception) {
                        break
                    }
                    val idx = compteur.incrementAndGet()
                    Thread({
                        try {
                            s.use { sock ->
                                PostQuantumTls.restrict(sock, arrayOf(PostQuantumTls.GROUP))
                                sock.needClientAuth = true
                                sock.soTimeout = 10_000
                                sock.startHandshake()
                                onConn(idx, sock.inputStream, sock.outputStream)
                            }
                        } catch (_: Exception) {
                            // fermeture normale de test
                        }
                    }, "broker-conn-$idx").apply { isDaemon = true }.start()
                }
            }, "broker-accept").apply { isDaemon = true }.start()
        }

        override fun close() {
            ouvert.set(false)
            runCatching { socket.close() }
        }
    }

    @Test
    fun ecritureMessageEchouePuisDisqueRevient_fermeProprementReconnecteEtAccuseTout() {
        val now = Instant.now().truncatedTo(ChronoUnit.SECONDS)
        val caHl = TestPki("CA HL", "organisation-a")
        val caApp = TestPki("CA App", "organisation-a")
        val srv = caHl.server("passerelle-1")
        val gw = emettreFeuille(caHl, "passerelle-1")
        val auteur = emettreFeuille(caApp, "telephone-mob-autre", "principal")
        val machine = "mob-a107"
        val kpCertTel = emettreFeuille(caApp, "telephone-$machine", "principal")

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
        val topicDescente = "federation/v1/descente/OU=principal,CN=${zone.cnCertificat}"
        val env1 = signerEnveloppe(auteur, gw, now, "msg-a107-1", machine)
        val env2 = signerEnveloppe(auteur, gw, now, "msg-a107-2", machine)

        val dir = tmpDir.newFolder("a107")
        val fichierBoite = File(dir, "agentbus-boite-et-rejeu.json")
        val bloqueurBoiteTmp = File(dir, "${fichierBoite.name}.tmp").apply {
            mkdirs()
            File(this, "occupant").writeText("plein")
        }

        val disconnectConn1 = AtomicBoolean(false)
        val finConn1Ns = AtomicLong(0L)
        val debutConn2Ns = AtomicLong(0L)
        val pubacksConn2 = CopyOnWriteArrayList<Int>()
        val conn2TousAccuses = CountDownLatch(1)
        val conn1Vue = CountDownLatch(1)
        val disqueLibere = AtomicBoolean(false)

        val access = InternetAccess(
            identity = ClientIdentity(
                alias = "telephone-$machine-tls",
                privateKey = { FakeStrongBox.OpaqueKey(kpCertTel.first.private) },
                chain = { arrayOf(kpCertTel.second, caApp.caCert) },
            ),
            alternateSigner = FakeStrongBox.provider,
        )

        val etats = CopyOnWriteArrayList<BusState>()
        val deuxMessagesRecus = CountDownLatch(1)

        BrokerMultiConn(caHl, srv, caApp) { idx, inp, out ->
            val connect = lirePaquetMqtt(inp) ?: return@BrokerMultiConn
            if (connect.first != 0x10) return@BrokerMultiConn
            out.write(byteArrayOf(0x20, 0x03, 0x00, 0x00, 0x00)) // CONNACK
            out.flush()
            if (idx == 1) {
                var subFait = false
                while (!disconnectConn1.get()) {
                    val pkt = lirePaquetMqtt(inp) ?: break
                    when (pkt.first) {
                        0x80 -> {
                            ecrireSuback(out, pkt.second)
                            if (!subFait) {
                                subFait = true
                                out.write(FakeTlsBroker.mqtt5PublishPacket(topicDescente, env1, qos = 1, packetId = 1))
                                out.write(FakeTlsBroker.mqtt5PublishPacket(topicDescente, env2, qos = 1, packetId = 2))
                                out.flush()
                                conn1Vue.countDown()
                                // Simuler le retour du disque peu après l'échec initial.
                                Thread {
                                    Thread.sleep(300L)
                                    bloqueurBoiteTmp.deleteRecursively()
                                    disqueLibere.set(true)
                                }.start()
                            }
                        }
                        0xE0 -> {
                            disconnectConn1.set(true)
                            finConn1Ns.set(System.nanoTime())
                            break
                        }
                        0x30 -> {
                            // Présence ou autre publish entrant QoS 1 : accuser si besoin pour laisser passer DISCONNECT.
                        }
                        else -> Unit
                    }
                }
            } else if (idx == 2) {
                debutConn2Ns.set(System.nanoTime())
                var subFait = false
                while (pubacksConn2.size < 2) {
                    val pkt = lirePaquetMqtt(inp) ?: break
                    when (pkt.first) {
                        0x80 -> {
                            ecrireSuback(out, pkt.second)
                            if (!subFait) {
                                subFait = true
                                // Le serveur représente le premier message (non accusé) puis le second.
                                out.write(FakeTlsBroker.mqtt5PublishPacket(topicDescente, env1, qos = 1, packetId = 1))
                                out.write(FakeTlsBroker.mqtt5PublishPacket(topicDescente, env2, qos = 1, packetId = 2))
                                out.flush()
                            }
                        }
                        0x40 -> {
                            if (pkt.second.size >= 2) {
                                val pid = ((pkt.second[0].toInt() and 0xff) shl 8) or (pkt.second[1].toInt() and 0xff)
                                pubacksConn2 += pid
                                if (pubacksConn2.contains(1) && pubacksConn2.contains(2)) {
                                    conn2TousAccuses.countDown()
                                }
                            }
                        }
                        else -> Unit
                    }
                }
            }
        }.use { broker ->
            val client = BusClient(
                ca = caApp.caCert,
                identiteMachine = machine,
                instance = "inst-a107",
                listener = { st ->
                    etats += st
                    val ids = st.inbox.map { it.id }.toSet()
                    if (ids.contains("msg-a107-1") && ids.contains("msg-a107-2")) {
                        deuxMessagesRecus.countDown()
                    }
                },
                candidates = { listOf(Endpoint("127.0.0.1", broker.port, mutualTls = true, label = "gw")) },
                internet = { InternetAvailability.Ready(access) },
                resolver = HostResolver { listOf(InetAddress.getLoopbackAddress()) },
                zone = zone,
                boitePersistante = BoiteEtAntiRejeu(fichierBoite),
            )
            try {
                client.connect()
                assertTrue("la connexion 1 doit recevoir la rafale initiale", conn1Vue.await(8, TimeUnit.SECONDS))
                assertTrue(
                    "après stockage_indisponible et retour du disque, le client doit se reconnecter et accuser les deux messages",
                    conn2TousAccuses.await(12, TimeUnit.SECONDS),
                )
                assertTrue("le client doit avoir fermé proprement (DISCONNECT) la connexion 1", disconnectConn1.get())
                assertTrue(
                    "le premier et le second message doivent tous deux être livrés sans action de l'utilisateur",
                    deuxMessagesRecus.await(5, TimeUnit.SECONDS),
                )
                assertEquals(setOf(1, 2), pubacksConn2.toSet())
                assertTrue(
                    "l'état doit avoir expliqué la reconnexion pour stockage indisponible : ${etats.map { it.connection to it.lastError }}",
                    etats.any {
                        it.connection.contains("stockage", ignoreCase = true) ||
                            (it.lastError?.contains("stockage", ignoreCase = true) == true &&
                                it.lastError?.contains("reconnexion", ignoreCase = true) == true)
                    },
                )
                val delaiMs = TimeUnit.NANOSECONDS.toMillis(debutConn2Ns.get() - finConn1Ns.get())
                assertTrue("le premier délai de reconnexion doit être d'au moins ~4 s (attendu 5 s, observé ${delaiMs} ms)", delaiMs >= 4_000L)
            } finally {
                bloqueurBoiteTmp.deleteRecursively()
                client.disconnectAndWait(1_500L)
            }
        }
    }

    @Test
    fun ecritureRevocationsEchoue_fermeEtFaitCroitrDelai5sA300sPuisRemetA5s() {
        val now = Instant.now().truncatedTo(ChronoUnit.SECONDS)
        val caHl = TestPki("CA HL", "organisation-a")
        val caApp = TestPki("CA App", "organisation-a")
        val admin = emettreFeuille(caHl, "admin-organisation-a")
        val zone = MaZone(
            zoneId = "zone-a",
            nomZone = "Zone A",
            organisationId = "organisation-a",
            nomOrganisation = "Org A",
            caPem = CertificateChainValidator.toPem(listOf(caApp.caCert)),
            caSha256 = CertificateChainValidator.sha256Certificat(caApp.caCert),
            identiteMachine = "mob-a107-rev",
            serveurInscriptionUrl = "https://join.exemple.org:8443",
            groupe = RattachementGroupe("principal", TypeControleur.PRINCIPAL, "claude@serveur-a"),
            criticite = NiveauCriticite.STANDARD,
            acces = listOf(AccesPasserelle("127.0.0.1", 8883)),
            inscritLe = now.toString(),
            confianceJson = TestPki.confianceJsonPourTest("organisation-a", "zone-a", "claude@serveur-a", "standard", caApp.caCert, caHl.caCert),
        )
        val dir = tmpDir.newFolder("a107-rev")
        val fichierRev = File(dir, "agentbus-revocations.json")
        val bloqueurTmp = File(dir, "${fichierRev.name}.tmp").apply {
            mkdirs()
            File(this, "occupant").writeText("plein")
        }

        val etats = CopyOnWriteArrayList<BusState>()
        val client = BusClient(
            ca = caApp.caCert,
            identiteMachine = zone.identiteMachine,
            instance = "inst-rev",
            listener = { etats += it },
            candidates = { emptyList() },
            internet = { InternetAvailability.Unavailable("test") },
            zone = zone,
            magasinRevocations = MagasinRevocations(fichierRev),
        )
        val fakeDisconnects = AtomicInteger(0)
        fun attacherFauxClient() {
            val fake = Proxy.newProxyInstance(
                Mqtt5AsyncClient::class.java.classLoader,
                arrayOf(Mqtt5AsyncClient::class.java),
            ) { _, m, _ ->
                when (m.name) {
                    "getState" -> MqttClientState.CONNECTED
                    "disconnect" -> {
                        fakeDisconnects.incrementAndGet()
                        CompletableFuture.completedFuture(null)
                    }
                    else -> null
                }
            } as Mqtt5AsyncClient
            client.attacherClientPourTest(fake)
        }

        val topicDescente = "federation/v1/descente/OU=principal,CN=${zone.cnCertificat}"
        val attendus = listOf("5 s", "10 s", "20 s", "40 s", "80 s", "160 s", "300 s", "300 s")
        try {
            attendus.forEachIndexed { i, libelleDelai ->
                attacherFauxClient()
                val doc = signerRevocation(admin, i + 1, now.minusSeconds(10))
                val charge = CanonicalJson.compact(linkedMapOf("v" to 1, "revocations" to listOf(doc))).toByteArray(Charsets.UTF_8)
                val pub = Proxy.newProxyInstance(
                    Mqtt5Publish::class.java.classLoader,
                    arrayOf(Mqtt5Publish::class.java),
                ) { _, m, _ ->
                    when (m.name) {
                        "getTopic" -> MqttTopic.of(topicDescente)
                        "getPayloadAsBytes" -> charge
                        else -> null
                    }
                } as Mqtt5Publish
                etats.clear()
                client.traiterPublicationPourTest(pub, "organisation-a/passerelle-1")
                Thread.sleep(100L)
                assertTrue(
                    "essai ${i + 1} : délai '$libelleDelai' attendu dans l'état, reçu : ${etats.map { it.connection to it.lastError }}",
                    etats.any { it.connection.contains(libelleDelai) || it.lastError?.contains(libelleDelai) == true },
                )
            }
            assertTrue("le client doit avoir été fermé proprement à chaque échec", fakeDisconnects.get() >= attendus.size)

            // Une écriture réussie remet le délai de stockage à 5 s.
            bloqueurTmp.deleteRecursively()
            val docOk = signerRevocation(admin, 20, now.minusSeconds(5))
            val chargeOk = CanonicalJson.compact(linkedMapOf("v" to 1, "revocations" to listOf(docOk))).toByteArray(Charsets.UTF_8)
            val pubOk = Proxy.newProxyInstance(
                Mqtt5Publish::class.java.classLoader,
                arrayOf(Mqtt5Publish::class.java),
            ) { _, m, _ ->
                when (m.name) {
                    "getTopic" -> MqttTopic.of(topicDescente)
                    "getPayloadAsBytes" -> chargeOk
                    else -> null
                }
            } as Mqtt5Publish
            client.traiterPublicationPourTest(pubOk, "organisation-a/passerelle-1")

            // Remettre le blocage : le délai doit repartir à 5 s.
            bloqueurTmp.mkdirs()
            File(bloqueurTmp, "occupant").writeText("plein")
            attacherFauxClient()
            val docRe = signerRevocation(admin, 21, now.minusSeconds(2))
            val chargeRe = CanonicalJson.compact(linkedMapOf("v" to 1, "revocations" to listOf(docRe))).toByteArray(Charsets.UTF_8)
            val pubRe = Proxy.newProxyInstance(
                Mqtt5Publish::class.java.classLoader,
                arrayOf(Mqtt5Publish::class.java),
            ) { _, m, _ ->
                when (m.name) {
                    "getTopic" -> MqttTopic.of(topicDescente)
                    "getPayloadAsBytes" -> chargeRe
                    else -> null
                }
            } as Mqtt5Publish
            etats.clear()
            client.traiterPublicationPourTest(pubRe, "organisation-a/passerelle-1")
            Thread.sleep(100L)
            assertTrue(
                "après succès disque, le délai doit repartir à '5 s', reçu : ${etats.map { it.connection to it.lastError }}",
                etats.any { it.connection.contains("5 s") || it.lastError?.contains("5 s") == true },
            )
        } finally {
            bloqueurTmp.deleteRecursively()
            client.disconnectAndWait(1_000L)
        }
    }
}
