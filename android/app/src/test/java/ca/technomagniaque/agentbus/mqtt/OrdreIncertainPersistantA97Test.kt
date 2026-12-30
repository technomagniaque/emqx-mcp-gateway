package ca.technomagniaque.agentbus.mqtt

import android.view.View
import android.view.ViewGroup
import android.widget.Button
import android.widget.EditText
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
import ca.technomagniaque.agentbus.federation.RegistreOrdresIncertains
import ca.technomagniaque.agentbus.federation.TypeControleur
import ca.technomagniaque.agentbus.tls.ClientIdentity
import ca.technomagniaque.agentbus.tls.FakeStrongBox
import ca.technomagniaque.agentbus.tls.FakeTlsBroker
import ca.technomagniaque.agentbus.tls.PostQuantumTls
import ca.technomagniaque.agentbus.tls.TestPki
import ca.technomagniaque.agentbus.ui.MainActivity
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
import org.junit.After
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.Robolectric
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.Shadows
import org.robolectric.annotation.Config
import org.robolectric.shadows.ShadowAlertDialog
import java.io.ByteArrayOutputStream
import java.io.File
import java.math.BigInteger
import java.net.InetAddress
import java.security.KeyPair
import java.security.SecureRandom
import java.security.cert.X509Certificate
import java.time.Instant
import java.util.Date
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit

/**
 * A97 : l'incertitude d'un ordre est persistée (avec `fsync`) avant l'envoi, survit au
 * redémarrage dans un nouveau `BusClient` sur les mêmes fichiers, sert à reconnaître l'avis,
 * et l'avis libère de nouveau la signature.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35])
class OrdreIncertainPersistantA97Test {

    @Before
    fun init() {
        WorkManagerTestInitHelper.initializeTestWorkManager(RuntimeEnvironment.getApplication())
        BusService.preparerSessionPourTest(null)
        ShadowAlertDialog.reset()
    }

    @After
    fun tearDown() {
        BusService.preparerSessionPourTest(null)
        ShadowAlertDialog.reset()
        val filesDir = RuntimeEnvironment.getApplication().filesDir
        File(filesDir, "agentbus-ordres-incertains.json").delete()
        File(filesDir, "agentbus-boite-et-rejeu.json").delete()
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

    private fun fauxPublish(topic: String, json: String): Mqtt5Publish =
        java.lang.reflect.Proxy.newProxyInstance(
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
    fun ordrePartiSansPuback_nouveauBusClientSurMemesFichiersBloqueSignatureEtAvisLaLibere() {
        val ctx = RuntimeEnvironment.getApplication()
        val caApp = TestPki("CA App", "organisation-a")
        val caHl = TestPki("CA HL", "organisation-a")
        val srv = caHl.server("passerelle-1")
        val machine = "mob-a97"
        val kpCertTel = emettreFeuille(caApp, "telephone-$machine", "principal")
        val access = InternetAccess(
            identity = ClientIdentity(
                alias = "telephone-$machine-tls",
                privateKey = { FakeStrongBox.OpaqueKey(kpCertTel.first.private) },
                chain = { arrayOf(kpCertTel.second, caApp.caCert) },
            ),
            alternateSigner = FakeStrongBox.provider,
        )

        val idOrdre = "ord-a97-persist-1"
        val recuParBroker = CountDownLatch(1)
        val connecte1 = CountDownLatch(1)

        val zone = FakeTlsBroker(
            pki = caHl,
            server = srv,
            groups = arrayOf(PostQuantumTls.GROUP),
            needClientAuth = true,
            sendConnack = true,
            clientCa = caApp,
            postConnackHook = { inp, _ ->
                val flux = ByteArrayOutputStream()
                val buf = ByteArray(1024)
                val fin = System.currentTimeMillis() + 6_000L
                while (System.currentTimeMillis() < fin) {
                    val n = try { inp.read(buf) } catch (_: Exception) { -1 }
                    if (n <= 0) break
                    flux.write(buf, 0, n)
                    if (flux.toByteArray().decodeToString().contains(idOrdre)) {
                        recuParBroker.countDown()
                        break
                    }
                }
            },
        ).use { broker ->
            val z = MaZone(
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
                acces = listOf(AccesPasserelle("127.0.0.1", broker.port)),
                inscritLe = "2026-12-20T00:00:00Z",
                confianceJson = TestPki.confianceJsonPourTest("organisation-a", "zone-a", "claude@serveur-a", "standard", caApp.caCert, caHl.caCert),
            )
            MaZoneStore(ctx).enregistrerNouvelleZone(z)

            val client1 = BusClient(
                ca = caApp.caCert,
                identiteMachine = machine,
                instance = "inst-a97",
                listener = { st -> if (st.connection == "connecté") connecte1.countDown() },
                candidates = { listOf(Endpoint("127.0.0.1", broker.port, mutualTls = true, label = "gw")) },
                internet = { InternetAvailability.Ready(access) },
                resolver = HostResolver { listOf(InetAddress.getLoopbackAddress()) },
                zone = z,
                boitePersistante = BoiteEtAntiRejeu(File(ctx.filesDir, "agentbus-boite-et-rejeu.json")),
            )
            try {
                client1.connect()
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
                client1.sendSignedOrder(payload) {}
                assertTrue("le broker doit recevoir le PUBLISH de l'ordre", recuParBroker.await(8, TimeUnit.SECONDS))
                Thread.sleep(300L)
            } finally {
                client1.disconnectAndWait(1_500L)
            }
            z
        }

        // Simulation d'une nouvelle instance / application tuée puis relancée sur les MÊMES fichiers (ctx.filesDir)
        val gen = BusService::class.java.getDeclaredField("generationCourante").apply { isAccessible = true }
            .get(null) as java.util.concurrent.atomic.AtomicLong
        val client2 = BusClient(
            ca = caApp.caCert,
            identiteMachine = machine,
            instance = "inst-a97",
            listener = { st -> BusService.appliquerEtatService(gen.get(), st) {} },
            candidates = { emptyList() },
            internet = { InternetAvailability.Unavailable("redemarre") },
            zone = zone,
            boitePersistante = BoiteEtAntiRejeu(File(ctx.filesDir, "agentbus-boite-et-rejeu.json")),
        )
        BusService.preparerSessionPourTest(client2)

        val controller = Robolectric.buildActivity(MainActivity::class.java).create().start().resume()
        val activity = controller.get()
        try {
            val orderText = MainActivity::class.java.getDeclaredField("orderText").apply { isAccessible = true }.get(activity) as EditText
            orderText.setText("commande a97")
            val boutons = mutableListOf<Button>()
            fun chercher(v: View) {
                if (v is Button) boutons += v
                if (v is ViewGroup) {
                    for (i in 0 until v.childCount) chercher(v.getChildAt(i))
                }
            }
            chercher(activity.window.decorView)
            val btnOrdre = boutons.first { it.text.toString().contains("Signer (empreinte)", ignoreCase = true) }

            assertTrue("A97 : client2 relu depuis le disque doit toujours être en incertitude", client2.aOrdreEnIncertitude())
            btnOrdre.performClick()
            assertNull(
                "A97 : après redémarrage, la signature d'un nouvel ordre doit rester bloquée",
                ShadowAlertDialog.getLatestAlertDialog(),
            )

            // L'avis portant cet id est reconnu malgré le redémarrage et libère la signature
            val topicDescente = "federation/v1/descente/OU=principal,CN=${zone.cnCertificat}"
            client2.traiterPublicationPourTest(
                fauxPublish(topicDescente, """{"v":1,"avis":{"id":"$idOrdre","code":"pas_controleur","raison":"test"}}"""),
                "organisation-a/passerelle-1",
            )
            Shadows.shadowOf(android.os.Looper.getMainLooper()).idle()

            assertFalse("A97 : l'avis reconnu doit lever l'incertitude", client2.aOrdreEnIncertitude())
            btnOrdre.performClick()
            val dlg = ShadowAlertDialog.getLatestAlertDialog()
            assertNotNull("A97 : après avis reconnu au redémarrage, on doit pouvoir signer de nouveau", dlg)
            dlg?.dismiss()
        } finally {
            Shadows.shadowOf(android.os.Looper.getMainLooper()).idle()
            controller.destroy()
            client2.disconnectAndWait(1_500L)
        }
    }

    @Test
    fun ecritureImpossibleEmpecheEnvoiOrdreEtEffacementZoneNettoieTout() {
        val ctx = RuntimeEnvironment.getApplication()
        val caApp = TestPki("CA App", "organisation-a")
        val caHl = TestPki("CA HL", "organisation-a")
        val z = MaZone(
            zoneId = "zone-a",
            nomZone = "Zone A",
            organisationId = "organisation-a",
            nomOrganisation = "Org A",
            caPem = CertificateChainValidator.toPem(listOf(caApp.caCert)),
            caSha256 = CertificateChainValidator.sha256Certificat(caApp.caCert),
            identiteMachine = "mob-a97-io",
            serveurInscriptionUrl = "https://join.exemple.org:8443",
            groupe = RattachementGroupe("principal", TypeControleur.PRINCIPAL, "claude@serveur-a"),
            criticite = NiveauCriticite.STANDARD,
            acces = listOf(AccesPasserelle("127.0.0.1", 8883)),
            inscritLe = "2026-12-20T00:00:00Z",
            confianceJson = TestPki.confianceJsonPourTest("organisation-a", "zone-a", "claude@serveur-a", "standard", caApp.caCert, caHl.caCert),
        )

        val repBloquant = File(ctx.filesDir, "incertains-bloquant").apply { mkdirs() }
        val publishCount = java.util.concurrent.atomic.AtomicInteger(0)
        val mockBuilder = java.lang.reflect.Proxy.newProxyInstance(
            com.hivemq.client.mqtt.mqtt5.message.publish.Mqtt5PublishBuilder.Send.Complete::class.java.classLoader,
            arrayOf(com.hivemq.client.mqtt.mqtt5.message.publish.Mqtt5PublishBuilder.Send.Complete::class.java),
        ) { proxy, m, _ ->
            if (m.name == "send") {
                publishCount.incrementAndGet()
                java.util.concurrent.CompletableFuture<com.hivemq.client.mqtt.mqtt5.message.publish.Mqtt5PublishResult>()
            } else {
                proxy
            }
        } as com.hivemq.client.mqtt.mqtt5.message.publish.Mqtt5PublishBuilder.Send.Complete<*>
        val mockClient = java.lang.reflect.Proxy.newProxyInstance(
            com.hivemq.client.mqtt.mqtt5.Mqtt5AsyncClient::class.java.classLoader,
            arrayOf(com.hivemq.client.mqtt.mqtt5.Mqtt5AsyncClient::class.java),
        ) { _, m, _ ->
            when (m.name) {
                "publishWith" -> mockBuilder
                "getState" -> com.hivemq.client.mqtt.MqttClientState.CONNECTED
                "disconnect" -> java.util.concurrent.CompletableFuture.completedFuture(null)
                else -> null
            }
        } as com.hivemq.client.mqtt.mqtt5.Mqtt5AsyncClient

        val etats = mutableListOf<BusState>()
        val client = BusClient(
            ca = caApp.caCert,
            identiteMachine = "mob-a97-io",
            instance = "i-io",
            listener = { etats += it },
            candidates = { emptyList() },
            internet = { InternetAvailability.Unavailable("test") },
            zone = z,
            registreOrdresIncertains = RegistreOrdresIncertains(repBloquant),
        )
        client.attacherClientPourTest(mockClient)
        var erreurDone: String? = null
        val payload = linkedMapOf<String, Any?>(
            "v" to 1,
            "corps" to CanonicalJson.compact(
                linkedMapOf(
                    "id" to "ord-io-1",
                    "expire" to LectureStricteProtocole.ecrireDateUtc(Instant.now().plusSeconds(300)),
                ),
            ),
            "signature" to linkedMapOf("cert_pem" to "s", "sig" to "s"),
            "chemin" to emptyList<Any>(),
        )
        client.sendSignedOrder(payload) { erreurDone = it }
        assertTrue("aucun PUBLISH ne doit partir si l'écriture échoue", publishCount.get() == 0)
        assertNotNull("une erreur claire doit être rendue : $erreurDone", erreurDone)
        assertTrue(
            "l'état doit signaler l'échec d'envoi : ${etats.lastOrNull()?.lastError}",
            etats.lastOrNull()?.lastError?.contains("NON envoyé") == true,
        )
        repBloquant.deleteRecursively()

        // Vérifier que BusService.effacerOrdresIncertains supprime principal, .tmp et .illisible-*
        val f = File(ctx.filesDir, "agentbus-ordres-incertains.json").apply { writeText("{}") }
        val fTmp = File(ctx.filesDir, "agentbus-ordres-incertains.json.tmp").apply { writeText("{}") }
        val fIllis = File(ctx.filesDir, "agentbus-ordres-incertains.json.illisible-123").apply { writeText("x") }
        assertTrue(BusService.effacerOrdresIncertains(ctx))
        assertFalse(f.exists())
        assertFalse(fTmp.exists())
        assertFalse(fIllis.exists())
    }
}
