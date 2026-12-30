package ca.technomagniaque.agentbus.mqtt

import android.widget.TextView
import androidx.work.testing.WorkManagerTestInitHelper
import ca.technomagniaque.agentbus.bus.CanonicalJson
import ca.technomagniaque.agentbus.crypto.CertificateChainValidator
import ca.technomagniaque.agentbus.federation.AccesPasserelle
import ca.technomagniaque.agentbus.federation.BoiteEtAntiRejeu
import ca.technomagniaque.agentbus.federation.LectureStricteProtocole
import ca.technomagniaque.agentbus.federation.MaZone
import ca.technomagniaque.agentbus.federation.MaZoneStore
import ca.technomagniaque.agentbus.federation.NiveauCriticite
import ca.technomagniaque.agentbus.federation.RattachementGroupe
import ca.technomagniaque.agentbus.federation.TypeControleur
import ca.technomagniaque.agentbus.tls.ClientIdentity
import ca.technomagniaque.agentbus.tls.FakeStrongBox
import ca.technomagniaque.agentbus.tls.FakeTlsBroker
import ca.technomagniaque.agentbus.tls.PostQuantumTls
import ca.technomagniaque.agentbus.tls.TestPki
import ca.technomagniaque.agentbus.ui.MainActivity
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
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import org.junit.runner.RunWith
import org.robolectric.Robolectric
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.Shadows
import org.robolectric.annotation.Config
import java.io.ByteArrayOutputStream
import java.io.File
import java.lang.reflect.Proxy
import java.math.BigInteger
import java.net.InetAddress
import java.security.KeyPair
import java.security.SecureRandom
import java.security.cert.X509Certificate
import java.time.Instant
import java.util.Date
import java.util.Optional
import java.util.concurrent.CompletableFuture
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicReference

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35])
class OrdresReseauEtSuiviA110A111Test {

    @get:Rule
    val tmpDir = TemporaryFolder()

    @Before
    fun init() {
        WorkManagerTestInitHelper.initializeTestWorkManager(RuntimeEnvironment.getApplication())
        BusService.preparerSessionPourTest(null)
    }

    @After
    fun tearDown() {
        val ctx = RuntimeEnvironment.getApplication()
        BusService.preparerSessionPourTest(null)
        BusService.effacerOrdresIncertains(ctx)
        BusService.effacerRegistreAntiRejeu(ctx)
        runCatching { MaZoneStore(ctx).quitterZone(true, {}) }
    }

    private fun emettreFeuille(pki: TestPki, cn: String, ou: String): Pair<KeyPair, X509Certificate> {
        val kp = TestPki.ecKeyPair()
        val now = System.currentTimeMillis()
        val builder = JcaX509v3CertificateBuilder(
            X500Name.getInstance(pki.caCert.subjectX500Principal.encoded),
            BigInteger(64, SecureRandom()),
            Date(now - 60_000),
            Date(now + 86_400_000L),
            X500Name("CN=$cn, OU=$ou, O=${pki.organisation}"),
            kp.public,
        )
        builder.addExtension(Extension.basicConstraints, true, BasicConstraints(false))
        builder.addExtension(Extension.extendedKeyUsage, false, ExtendedKeyUsage(KeyPurposeId.id_kp_clientAuth))
        val signer = JcaContentSignerBuilder("SHA256withECDSA").build(pki.caKeys.private)
        return kp to JcaX509CertificateConverter().getCertificate(builder.build(signer))
    }

    private fun creerZone(caApp: TestPki, caHl: TestPki, machine: String, port: Int): MaZone = MaZone(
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
        inscritLe = "2026-12-30T10:00:00Z",
        confianceJson = TestPki.confianceJsonPourTest("organisation-a", "zone-a", "claude@serveur-a", "standard", caApp.caCert, caHl.caCert),
    )

    private fun fauxClientPuback(): Mqtt5AsyncClient {
        val okRes = Proxy.newProxyInstance(
            Mqtt5PublishResult::class.java.classLoader,
            arrayOf(Mqtt5PublishResult::class.java),
        ) { _, m, _ -> if (m.name == "getError") Optional.empty<Throwable>() else null } as Mqtt5PublishResult
        val fakeSend = Proxy.newProxyInstance(
            Mqtt5PublishBuilder.Send.Complete::class.java.classLoader,
            arrayOf(Mqtt5PublishBuilder.Send.Complete::class.java),
        ) { proxy, m, _ ->
            if (m.name == "send") CompletableFuture.completedFuture(okRes) else proxy
        } as Mqtt5PublishBuilder.Send.Complete<*>
        return Proxy.newProxyInstance(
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
    }

    private fun fauxPublish(topic: String, json: String): Mqtt5Publish =
        Proxy.newProxyInstance(
            Mqtt5Publish::class.java.classLoader,
            arrayOf(Mqtt5Publish::class.java),
        ) { _, m, _ ->
            when (m.name) {
                "getTopic" -> MqttTopic.of(topic)
                "getPayloadAsBytes" -> json.toByteArray(Charsets.UTF_8)
                else -> null
            }
        } as Mqtt5Publish

    @Test
    fun a110_changementReseauPendantEnvoi_annonceIncertitudeEtBloqueSignature() {
        val caApp = TestPki("CA App", "organisation-a")
        val caHl = TestPki("CA HL", "organisation-a")
        val srv = caHl.server("passerelle-1")
        val machine = "mob-a110"
        val kpTel = emettreFeuille(caApp, "telephone-$machine", "principal")
        val access = InternetAccess(
            identity = ClientIdentity(
                alias = "telephone-$machine-tls",
                privateKey = { FakeStrongBox.OpaqueKey(kpTel.first.private) },
                chain = { arrayOf(kpTel.second, caApp.caCert) },
            ),
            alternateSigner = FakeStrongBox.provider,
        )

        val idOrdre = "ord-a110-net-1"
        val ordreRecuParBroker1 = CountDownLatch(1)
        val connecte1 = CountDownLatch(1)
        val callbackLatch = CountDownLatch(1)
        val callbackMsg = AtomicReference<String?>(null)
        val etats = CopyOnWriteArrayList<BusState>()

        FakeTlsBroker(
            pki = caHl,
            server = srv,
            groups = arrayOf(PostQuantumTls.GROUP),
            needClientAuth = true,
            sendConnack = true,
            clientCa = caApp,
        ).use { broker2 ->
            FakeTlsBroker(
                pki = caHl,
                server = srv,
                groups = arrayOf(PostQuantumTls.GROUP),
                needClientAuth = true,
                sendConnack = true,
                clientCa = caApp,
                postConnackHook = { inp, _ ->
                    val flux = ByteArrayOutputStream()
                    val buf = ByteArray(1024)
                    val fin = System.currentTimeMillis() + 5_000L
                    while (System.currentTimeMillis() < fin) {
                        val n = try { inp.read(buf) } catch (_: Exception) { -1 }
                        if (n <= 0) break
                        flux.write(buf, 0, n)
                        if (flux.toByteArray().decodeToString().contains(idOrdre)) {
                            ordreRecuParBroker1.countDown()
                            Thread.sleep(2_000L)
                            break
                        }
                    }
                },
            ).use { broker1 ->
                val endpointCourant = AtomicReference(Endpoint("127.0.0.1", broker1.port, mutualTls = true, label = "gw1"))
                val zone = creerZone(caApp, caHl, machine, broker1.port)
                val dir = tmpDir.newFolder("a110")
                val client = BusClient(
                    ca = caApp.caCert,
                    identiteMachine = machine,
                    instance = "inst-a110",
                    listener = { st ->
                        etats += st
                        if (st.connection == "connecté") connecte1.countDown()
                    },
                    candidates = { listOf(endpointCourant.get()) },
                    internet = { InternetAvailability.Ready(access) },
                    resolver = HostResolver { listOf(InetAddress.getLoopbackAddress()) },
                    zone = zone,
                    boitePersistante = BoiteEtAntiRejeu(File(dir, "boite.json")),
                )
                try {
                    client.connect()
                    assertTrue(connecte1.await(10, TimeUnit.SECONDS))

                    val payload = linkedMapOf<String, Any?>(
                        "v" to 1,
                        "corps" to CanonicalJson.compact(
                            linkedMapOf(
                                "id" to idOrdre,
                                "expire" to LectureStricteProtocole.ecrireDateUtc(Instant.now().plusSeconds(300)),
                            ),
                        ),
                        "signature" to linkedMapOf("cert_pem" to "s", "sig" to "s"),
                        "chemin" to emptyList<Any>(),
                    )
                    client.sendSignedOrder(payload) { msg ->
                        callbackMsg.set(msg)
                        callbackLatch.countDown()
                    }
                    assertTrue("broker1 doit recevoir le PUBLISH", ordreRecuParBroker1.await(8, TimeUnit.SECONDS))

                    // Simule un changement de réseau (onNetworkChanged) avant la réception du PUBACK.
                    endpointCourant.set(Endpoint("127.0.0.1", broker2.port, mutualTls = true, label = "gw2"))
                    client.onNetworkChanged()

                    assertTrue("A110 : l'appelant doit être averti sans attendre 24 h", callbackLatch.await(5, TimeUnit.SECONDS))
                    assertTrue(
                        "A110 : message attendu 'envoi non confirmé', reçu : ${callbackMsg.get()}",
                        callbackMsg.get()?.contains("envoi non confirmé", ignoreCase = true) == true,
                    )
                    assertTrue(
                        "A110 : lastError doit annoncer l'envoi non confirmé : ${etats.map { it.lastError }}",
                        etats.any { it.lastError?.contains("envoi non confirmé", ignoreCase = true) == true },
                    )
                    assertTrue("A110 : la signature doit rester bloquée", client.aOrdreEnIncertitude())
                } finally {
                    client.disconnectAndWait(1_500L)
                }
            }
        }
    }

    @Test
    fun a111_ordreAccusePubackPuisRedemarrage_avisRefusReconnuEtEcranDitRelais() {
        val ctx = RuntimeEnvironment.getApplication()
        val caApp = TestPki("CA App", "organisation-a")
        val caHl = TestPki("CA HL", "organisation-a")
        val machine = "mob-a111"
        val zone = creerZone(caApp, caHl, machine, 8883)
        MaZoneStore(ctx).enregistrerNouvelleZone(zone)

        val idOrdre = "ord-a111-puback-1"
        val boiteFile = File(ctx.filesDir, "agentbus-boite-et-rejeu.json")

        // 1) Envoi d'un ordre avec PUBACK réussi, et vérification du texte affiché par MainActivity.
        val client1 = BusClient(
            ca = caApp.caCert,
            identiteMachine = machine,
            instance = "inst-a111",
            listener = { st -> BusService.appliquerEtatService(st) {} },
            candidates = { emptyList() },
            internet = { InternetAvailability.Unavailable("test") },
            zone = zone,
            boitePersistante = BoiteEtAntiRejeu(boiteFile),
        )
        client1.attacherClientPourTest(fauxClientPuback())
        BusService.preparerSessionPourTest(client1)

        val controller = Robolectric.buildActivity(MainActivity::class.java).create().start().resume()
        val activity = controller.get()
        val orderStatus = MainActivity::class.java.getDeclaredField("orderStatus").apply { isAccessible = true }.get(activity) as TextView
        val method = MainActivity::class.java.getDeclaredMethod(
            "envoyerPayloadOrdreSigne",
            Map::class.java,
            String::class.java,
            String::class.java,
            String::class.java,
        ).apply { isAccessible = true }

        val payload = linkedMapOf<String, Any?>(
            "v" to 1,
            "corps" to CanonicalJson.compact(
                linkedMapOf(
                    "id" to idOrdre,
                    "expire" to LectureStricteProtocole.ecrireDateUtc(Instant.now().plusSeconds(300)),
                ),
            ),
            "signature" to linkedMapOf("cert_pem" to "s", "sig" to "s"),
            "chemin" to emptyList<Any>(),
        )
        method.invoke(activity, payload, idOrdre, "claude@serveur-a", "sauvegarder")
        Shadows.shadowOf(android.os.Looper.getMainLooper()).idle()

        val statutUi = orderStatus.text.toString()
        assertFalse("A111 : après PUBACK seul, l'écran ne doit pas dire 'envoyé à' comme si c'était confirmé : '$statutUi'", statutUi.contains("envoyé à", ignoreCase = true))
        assertTrue(
            "A111 : l'écran doit indiquer transmis/remis au relais en attente : '$statutUi'",
            statutUi.contains("relais", ignoreCase = true) || statutUi.contains("attente", ignoreCase = true),
        )
        controller.destroy()
        client1.disconnectAndWait(1_000L)

        // 2) Redémarrage : client2 sur les mêmes fichiers doit toujours reconnaître l'avis et garder A104.
        val etats2 = mutableListOf<BusState>()
        val client2 = BusClient(
            ca = caApp.caCert,
            identiteMachine = machine,
            instance = "inst-a111",
            listener = { etats2 += it },
            candidates = { emptyList() },
            internet = { InternetAvailability.Unavailable("test") },
            zone = zone,
            boitePersistante = BoiteEtAntiRejeu(boiteFile),
        )
        val topicDescente = "federation/v1/descente/OU=principal,CN=${zone.cnCertificat}"
        client2.traiterPublicationPourTest(
            fauxPublish(topicDescente, """{"v":1,"avis":{"id":"$idOrdre","code":"signature_invalide","raison":"cle inconnue"}}"""),
            "organisation-a/passerelle-1",
        )

        val dernier = etats2.lastOrNull()
        assertNotNull("A111 : l'avis de refus reçu après redémarrage doit être reconnu", dernier?.dernierAvisRefus)
        assertEquals(idOrdre, dernier?.dernierAvisRefus?.id)
        assertNull(
            "A111 : aucun rejet avis_non_sollicite attendu : ${dernier?.lastError}",
            dernier?.lastError?.takeIf { it.contains("avis_non_sollicite") },
        )
        assertTrue("l'avis doit figurer dans la boîte", client2.chargerInboxPourTest().any { it.avisRefus?.id == idOrdre })

        // Même après redémarrage, un `pris` consécutif à un avis définitif ne rend pas la clé acceptée (A104).
        client2.traiterPublicationPourTest(
            fauxPublish(topicDescente, """{"v":1,"pris":["organisation-a/zone-a/$idOrdre"]}"""),
            "organisation-a/passerelle-1",
        )
        assertEquals(StatutCleOrdresTelephone.PAS_ENCORE_ESSAYEE, client2.etatActuel().statutCleOrdres)
        client2.disconnectAndWait(1_000L)
    }
}
