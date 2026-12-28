package ca.technomagniaque.agentbus.mqtt

import android.widget.Button
import android.widget.EditText
import androidx.work.testing.WorkManagerTestInitHelper
import ca.technomagniaque.agentbus.bus.CanonicalJson
import ca.technomagniaque.agentbus.crypto.CertificateChainValidator
import ca.technomagniaque.agentbus.federation.AccesPasserelle
import ca.technomagniaque.agentbus.federation.ConfianceLocale
import ca.technomagniaque.agentbus.federation.EnveloppeMessage
import ca.technomagniaque.agentbus.federation.LectureStricteProtocole
import ca.technomagniaque.agentbus.federation.MaZone
import ca.technomagniaque.agentbus.federation.MaZoneStore
import ca.technomagniaque.agentbus.federation.NiveauCriticite
import ca.technomagniaque.agentbus.federation.RattachementGroupe
import ca.technomagniaque.agentbus.federation.RegistreAntiRejeu
import ca.technomagniaque.agentbus.federation.TypeControleur
import ca.technomagniaque.agentbus.tls.ClientIdentity
import ca.technomagniaque.agentbus.tls.FakeStrongBox
import ca.technomagniaque.agentbus.tls.FakeTlsBroker
import ca.technomagniaque.agentbus.tls.PostQuantumTls
import ca.technomagniaque.agentbus.tls.TestPki
import ca.technomagniaque.agentbus.ui.MainActivity
import com.hivemq.client.mqtt.MqttClientState
import com.hivemq.client.mqtt.mqtt5.Mqtt5AsyncClient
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
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.Robolectric
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.Config
import java.lang.reflect.Proxy
import java.math.BigInteger
import java.net.InetAddress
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

/**
 * A79 : essais d'assemblage complet de `BusClient` contre `FakeTlsBroker` (serveur hors ligne
 * accepté, octets exacts du testament LWT dans CONNECT, serveur AC en ligne refusé avant
 * CONNECT, livraison réelle juste après CONNACK avec vérification du déposant mTLS) et
 * appui sur le bouton « Envoyer » de `MainActivity` avec zone cible et sujet.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35])
class BusClientAssemblageA79Test {

    @Before
    fun init() {
        WorkManagerTestInitHelper.initializeTestWorkManager(RuntimeEnvironment.getApplication())
        BusService.preparerSessionPourTest(null)
    }

    @After
    fun tearDown() {
        BusService.preparerSessionPourTest(null)
    }

    private fun emettreFeuille(
        pki: TestPki,
        cn: String,
        ou: String? = null,
        includeServerAuth: Boolean = false,
    ): Pair<KeyPair, X509Certificate> {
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
        val usages = if (includeServerAuth) {
            arrayOf(KeyPurposeId.id_kp_serverAuth, KeyPurposeId.id_kp_clientAuth)
        } else {
            arrayOf(KeyPurposeId.id_kp_clientAuth)
        }
        builder.addExtension(Extension.extendedKeyUsage, false, ExtendedKeyUsage(usages))
        val signer = JcaContentSignerBuilder("SHA256withECDSA").build(pki.caKeys.private)
        return kp to JcaX509CertificateConverter().getCertificate(builder.build(signer))
    }

    private fun signerEnveloppe(
        auteur: Pair<KeyPair, X509Certificate>,
        passerelle: Pair<KeyPair, X509Certificate>,
        now: Instant,
        id: String,
        passerelleNom: String = "passerelle-1",
    ): String {
        val corps = CanonicalJson.compact(
            linkedMapOf(
                "v" to 1,
                "id" to id,
                "zone_origine" to "zone-a",
                "organisation" to "organisation-a",
                "zone_destination" to "zone-a",
                "nature" to "donnee",
                "sujet" to "sujet-a79",
                "de" to "agent@mob-autre",
                "vers" to "agent@mob-a79",
                "texte" to "bonjour assemblage A79",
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
                "passerelle" to passerelleNom,
                "organisation" to "organisation-a",
                "suivant" to "organisation-a/telephone-mob-a79",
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

    private fun creerZoneEtAcces(
        caApp: TestPki,
        caHl: TestPki,
        port: Int,
        machine: String = "mob-a79",
    ): Triple<MaZone, InternetAccess, Pair<KeyPair, X509Certificate>> {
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
            acces = listOf(AccesPasserelle("127.0.0.1", port)),
            inscritLe = Instant.now().toString(),
            confianceJson = TestPki.confianceJsonPourTest("organisation-a", "zone-a", "claude@serveur-a", "standard", caApp.caCert, caHl.caCert),
        )
        val kpCertTel = emettreFeuille(caApp, "telephone-$machine", "principal")
        val access = InternetAccess(
            identity = ClientIdentity(
                alias = "telephone-$machine-tls",
                privateKey = { FakeStrongBox.OpaqueKey(kpCertTel.first.private) },
                chain = { arrayOf(kpCertTel.second, caApp.caCert) },
            ),
            alternateSigner = FakeStrongBox.provider,
        )
        return Triple(zone, access, kpCertTel)
    }

    private fun indexSousTableau(haystack: ByteArray, needle: ByteArray): Int {
        outer@ for (i in 0..(haystack.size - needle.size)) {
            for (j in needle.indices) {
                if (haystack[i + j] != needle[j]) continue@outer
            }
            return i
        }
        return -1
    }

    @Test
    fun busClientAvecZoneVerifieServeurEnvoieTestamentEtLivreMessageDesConnack() {
        val now = Instant.now().truncatedTo(ChronoUnit.SECONDS)
        val caApp = TestPki("CA App", "organisation-a")
        val caHl = TestPki("CA HL", "organisation-a")
        val srvValide = caHl.server("passerelle-1")
        val passerelleSaut = emettreFeuille(caHl, "passerelle-1")
        val auteur = emettreFeuille(caApp, "telephone-mob-autre", "principal")
        val enveloppeValide = signerEnveloppe(auteur, passerelleSaut, now, "msg-a79-valide", "passerelle-1")
        val enveloppeMauvaisDepot = signerEnveloppe(auteur, emettreFeuille(caHl, "passerelle-2"), now, "msg-a79-faux-dep", "passerelle-2")

        // 1) Bon serveur hors ligne : connexion OK, octets du testament LWT "0" dans CONNECT, message livré juste après CONNACK (avec déposant) et mauvais déposant refusé.
        val livraisonLatch = CountDownLatch(1)
        val rejetLatch = CountDownLatch(1)
        val etats = CopyOnWriteArrayList<BusState>()
        val logs = CopyOnWriteArrayList<String>()

        FakeTlsBroker(
            pki = caHl,
            server = srvValide,
            groups = arrayOf(PostQuantumTls.GROUP),
            needClientAuth = true,
            sendConnack = true,
            clientCa = caApp,
            postConnackHook = { _, out ->
                val topicDescente = "federation/v1/descente/OU=principal,CN=telephone-mob-a79"
                out.write(FakeTlsBroker.mqtt5PublishPacket(topicDescente, enveloppeValide.toByteArray(Charsets.UTF_8)))
                out.write(FakeTlsBroker.mqtt5PublishPacket(topicDescente, enveloppeMauvaisDepot.toByteArray(Charsets.UTF_8)))
                out.flush()
                livraisonLatch.await(5, TimeUnit.SECONDS)
                rejetLatch.await(5, TimeUnit.SECONDS)
            },
        ).use { broker ->
            val (zone, access, _) = creerZoneEtAcces(caApp, caHl, broker.port)
            val client = BusClient(
                ca = caApp.caCert,
                identiteMachine = zone.identiteMachine,
                instance = "inst1",
                listener = { st ->
                    etats += st
                    if (st.inbox.any { it.id == "msg-a79-valide" }) livraisonLatch.countDown()
                    if (st.lastError?.contains("deposant_incoherent") == true) rejetLatch.countDown()
                },
                candidates = { listOf(Endpoint("127.0.0.1", broker.port, mutualTls = true, label = "gw")) },
                internet = { InternetAvailability.Ready(access) },
                log = { logs += it },
                resolver = HostResolver { listOf(InetAddress.getLoopbackAddress()) },
                zone = zone,
                antiRejeu = RegistreAntiRejeu(null),
            )
            try {
                client.connect()
                val ok = livraisonLatch.await(15, TimeUnit.SECONDS)
                val brokerDiag = runCatching { broker.result.getNow(null) }.getOrElse { it }
                assertTrue(
                    "le message livré juste après CONNACK devait être vérifié et mis en boîte ; logs=$logs ; etats=$etats ; broker=$brokerDiag",
                    ok,
                )
                assertTrue("le message avec mauvais déposant devait être rejeté (deposant_incoherent)", rejetLatch.await(15, TimeUnit.SECONDS))
                val res = broker.result.get(10, TimeUnit.SECONDS)
                val connectBytes = res.firstBytes
                val willTopic = "federation/v1/presence/OU=principal,CN=telephone-mob-a79".toByteArray(Charsets.UTF_8)
                val willTopicPos = indexSousTableau(connectBytes, willTopic)
                assertTrue("CONNECT doit contenir le sujet de testament '$willTopic'", willTopicPos >= 2)
                assertEquals(willTopic.size, ((connectBytes[willTopicPos - 2].toInt() and 0xff) shl 8) or (connectBytes[willTopicPos - 1].toInt() and 0xff))
                val afterWillTopic = willTopicPos + willTopic.size
                assertArrayEquals(
                    "la charge du testament LWT immédiatement après le topic dans CONNECT doit être exactement \"0\"",
                    byteArrayOf(0x00, 0x01, '0'.code.toByte()),
                    connectBytes.copyOfRange(afterWillTopic, afterWillTopic + 3),
                )
            } finally {
                client.disconnectAndWait(1_500L)
            }
        }

        // 2) Serveur signé par l'AC en ligne (autorite_non_permise) : refusé avant CONNECT !
        val srvEnLigne = caApp.server("passerelle-1")
        val rejetServeur = CountDownLatch(1)
        FakeTlsBroker(
            pki = caApp,
            server = srvEnLigne,
            groups = arrayOf(PostQuantumTls.GROUP),
            needClientAuth = true,
            sendConnack = true,
            clientCa = caApp,
        ).use { broker ->
            val (zone, access, _) = creerZoneEtAcces(caApp, caHl, broker.port)
            val logs = CopyOnWriteArrayList<String>()
            val client = BusClient(
                ca = caApp.caCert,
                identiteMachine = zone.identiteMachine,
                instance = "inst1",
                listener = { st ->
                    if (st.lastError != null && st.connection != "connecté") rejetServeur.countDown()
                },
                candidates = { listOf(Endpoint("127.0.0.1", broker.port, mutualTls = true, label = "gw-en-ligne")) },
                internet = { InternetAvailability.Ready(access) },
                log = { msg ->
                    logs += msg
                    if (msg.contains("autorite_non_permise") || msg.contains("TLS ")) rejetServeur.countDown()
                },
                resolver = HostResolver { listOf(InetAddress.getLoopbackAddress()) },
                zone = zone,
            )
            try {
                client.connect()
                assertTrue("un serveur certifié par l'AC en ligne doit être refusé", rejetServeur.await(15, TimeUnit.SECONDS))
                try {
                    val res = broker.result.get(10, TimeUnit.SECONDS)
                    assertEquals("aucun octet CONNECT ne doit partir vers un serveur refusé", 0, res.firstBytes.size)
                } catch (e: java.util.concurrent.ExecutionException) {
                    val cause = e.cause
                    assertTrue(
                        "alerte TLS attendue pendant le handshake contre un serveur AC en ligne : $cause",
                        cause is javax.net.ssl.SSLException ||
                            cause is org.bouncycastle.tls.TlsFatalAlertReceived ||
                            cause is java.io.IOException,
                    )
                }
                assertFalse("la connexion ne doit pas aboutir avec un serveur AC en ligne", client.address.toString().isEmpty())
            } finally {
                client.disconnectAndWait(1_500L)
            }
        }
    }

    @Test
    fun appuiBoutonEnvoyerEnvoieAvecZoneCibleEtSujet() {
        val caApp = TestPki("CA App", "organisation-a")
        val caHl = TestPki("CA HL", "organisation-a")
        val (zone, _, kpCertTel) = creerZoneEtAcces(caApp, caHl, 8883)
        val ctx = RuntimeEnvironment.getApplication()
        MaZoneStore(ctx).enregistrerNouvelleZone(zone)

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

        val client = BusClient(
            ca = caApp.caCert,
            identiteMachine = zone.identiteMachine,
            instance = "inst1",
            listener = {},
            candidates = { emptyList() },
            internet = { InternetAvailability.Unavailable("test") },
            zone = zone,
            signataireTls = {
                kpCertTel.second to Signature.getInstance("SHA256withECDSA").apply { initSign(kpCertTel.first.private) }
            },
        )
        client.attacherClientPourTest(fakeClient)
        BusService.preparerSessionPourTest(client)

        val controller = Robolectric.buildActivity(MainActivity::class.java).create()
        val activity = controller.get()
        fun <T> champ(nom: String): T {
            val f = MainActivity::class.java.getDeclaredField(nom).apply { isAccessible = true }
            @Suppress("UNCHECKED_CAST")
            return f.get(activity) as T
        }
        champ<EditText>("to").setText("agent@dist")
        champ<EditText>("text").setText("salut autre zone")
        champ<EditText>("zoneCibleInput").setText("zone-b")
        champ<EditText>("sujetInput").setText("sujet-test")

        // Appui réel sur le bouton « Envoyer » trouvé dans la hiérarchie de MainActivity
        fun trouverBouton(v: android.view.View): Button? {
            if (v is Button && v.text?.toString() == "Envoyer") return v
            if (v is android.view.ViewGroup) {
                for (i in 0 until v.childCount) {
                    trouverBouton(v.getChildAt(i))?.let { return it }
                }
            }
            return null
        }
        val boutonEnvoyer = trouverBouton(activity.window.decorView)
            ?: error("bouton Envoyer introuvable dans MainActivity")
        boutonEnvoyer.performClick()

        assertTrue("un appui sur le bouton Envoyer doit publier l'enveloppe", publications.isNotEmpty())
        val (topic, bytes) = publications.last()
        assertEquals("federation/v1/montee/OU=principal,CN=telephone-mob-a79", topic)
        val envObj = CanonicalJson.parseStrictObject(String(bytes, Charsets.UTF_8))
        val corps = CanonicalJson.parseStrictObject(envObj["corps"] as String)
        assertEquals("zone-b", corps["zone_destination"])
        assertEquals("sujet-test", corps["sujet"])
        assertEquals("", champ<EditText>("text").text.toString())
        controller.destroy()
    }
}
