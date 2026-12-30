package ca.technomagniaque.agentbus.mqtt

import android.view.View
import android.view.ViewGroup
import android.widget.Button
import android.widget.EditText
import android.widget.TextView
import androidx.work.testing.WorkManagerTestInitHelper
import ca.technomagniaque.agentbus.bus.CanonicalJson
import ca.technomagniaque.agentbus.crypto.CertificateChainValidator
import ca.technomagniaque.agentbus.federation.AccesPasserelle
import ca.technomagniaque.agentbus.federation.ConfianceLocale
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
import java.math.BigInteger
import java.net.InetAddress
import java.security.KeyPair
import java.security.SecureRandom
import java.security.cert.X509Certificate
import java.time.Instant
import java.util.Date
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger

/**
 * A96 : vrai `BusClient` contre `FakeTlsBroker` qui reçoit le PUBLISH de l'ordre,
 * ne renvoie aucun PUBACK et ferme immédiatement la connexion.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35])
class OrdreIncertainReelA96Test {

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

    @Test
    fun vraiBrokerCoupeSansPuback_avertitEnQuelquesSecondesBloqueSignatureEtNeRenvoiePasALaReconnexion() {
        val ctx = RuntimeEnvironment.getApplication()
        val idOrdre = "ord-a96-reel-1"

        val ordreRecuParBroker1 = CountDownLatch(1)
        val reconnexionBroker2 = CountDownLatch(1)
        val secondPublishOrdreDetecte = java.util.concurrent.atomic.AtomicBoolean(false)

        val portRef = AtomicInteger(0)
        val etats = CopyOnWriteArrayList<BusState>()
        val connecte1 = CountDownLatch(1)
        val alerteCoupure = CountDownLatch(1)

        val caAppReal = TestPki("CA App Reel", "organisation-a")
        val caHlReal = TestPki("CA HL Reel", "organisation-a")
        val srvReal = caHlReal.server("passerelle-1")
        val machine = "mob-a96"
        val kpCertTel = emettreFeuille(caAppReal, "telephone-$machine", "principal")
        val accessReal = InternetAccess(
            identity = ClientIdentity(
                alias = "telephone-$machine-tls",
                privateKey = { FakeStrongBox.OpaqueKey(kpCertTel.first.private) },
                chain = { arrayOf(kpCertTel.second, caAppReal.caCert) },
            ),
            alternateSigner = FakeStrongBox.provider,
        )

        // Broker 2 : accepte la reconnexion et écoute si un second PUBLISH du même ordre arrive
        FakeTlsBroker(
            pki = caHlReal,
            server = srvReal,
            groups = arrayOf(PostQuantumTls.GROUP),
            needClientAuth = true,
            sendConnack = true,
            clientCa = caAppReal,
            postConnackHook = { inp, _ ->
                reconnexionBroker2.countDown()
                val flux = ByteArrayOutputStream()
                val buf = ByteArray(1024)
                val finEcoute = System.currentTimeMillis() + 1_500L
                while (System.currentTimeMillis() < finEcoute) {
                    val n = try { inp.read(buf) } catch (_: Exception) { -1 }
                    if (n <= 0) break
                    flux.write(buf, 0, n)
                    if (flux.toByteArray().decodeToString().contains(idOrdre)) {
                        secondPublishOrdreDetecte.set(true)
                        break
                    }
                }
            },
        ).use { broker2 ->
            // Broker 1 : reçoit le PUBLISH contenant idOrdre, ne répond pas de PUBACK et ferme !
            FakeTlsBroker(
                pki = caHlReal,
                server = srvReal,
                groups = arrayOf(PostQuantumTls.GROUP),
                needClientAuth = true,
                sendConnack = true,
                clientCa = caAppReal,
                postConnackHook = { inp, _ ->
                    // Basculer le prochain endpoint vers broker2 avant même de fermer
                    portRef.set(broker2.port)
                    val flux = ByteArrayOutputStream()
                    val buf = ByteArray(1024)
                    val finAttente = System.currentTimeMillis() + 6_000L
                    while (System.currentTimeMillis() < finAttente) {
                        val n = try { inp.read(buf) } catch (_: Exception) { -1 }
                        if (n <= 0) break
                        flux.write(buf, 0, n)
                        if (flux.toByteArray().decodeToString().contains(idOrdre)) {
                            ordreRecuParBroker1.countDown()
                            break
                        }
                    }
                    // Ne renvoie JAMAIS de PUBACK et ferme aussitôt le socket en sortant du hook.
                },
            ).use { broker1 ->
                portRef.set(broker1.port)
                val zone = MaZone(
                    zoneId = "zone-a",
                    nomZone = "Zone A",
                    organisationId = "organisation-a",
                    nomOrganisation = "Org A",
                    caPem = CertificateChainValidator.toPem(listOf(caAppReal.caCert)),
                    caSha256 = CertificateChainValidator.sha256Certificat(caAppReal.caCert),
                    identiteMachine = machine,
                    serveurInscriptionUrl = "https://join.exemple.org:8443",
                    groupe = RattachementGroupe("principal", TypeControleur.PRINCIPAL, "claude@serveur-a"),
                    criticite = NiveauCriticite.STANDARD,
                    acces = listOf(AccesPasserelle("127.0.0.1", broker1.port)),
                    inscritLe = "2026-12-20T00:00:00Z",
                    confianceJson = TestPki.confianceJsonPourTest(
                        organisation = "organisation-a",
                        zone = "zone-a",
                        controleur = "claude@serveur-a",
                        criticite = "standard",
                        caAppareils = caAppReal.caCert,
                        caHorsLigne = caHlReal.caCert,
                    ),
                )
                MaZoneStore(ctx).enregistrerNouvelleZone(zone)

                val gen = BusService::class.java.getDeclaredField("generationCourante").apply { isAccessible = true }
                    .get(null) as java.util.concurrent.atomic.AtomicLong
                val client = BusClient(
                    ca = caAppReal.caCert,
                    identiteMachine = machine,
                    instance = "inst-a96",
                    listener = { st ->
                        etats += st
                        BusService.appliquerEtatService(gen.get(), st) {}
                        if (st.connection == "connecté" && connecte1.count > 0) connecte1.countDown()
                        if (st.lastError?.contains("envoi non confirmé", ignoreCase = true) == true &&
                            st.connection != "connecté" &&
                            ordreRecuParBroker1.count == 0L
                        ) {
                            alerteCoupure.countDown()
                        }
                    },
                    candidates = { listOf(Endpoint("127.0.0.1", portRef.get(), mutualTls = true, label = "gw")) },
                    internet = { InternetAvailability.Ready(accessReal) },
                    resolver = HostResolver { listOf(InetAddress.getLoopbackAddress()) },
                    zone = zone,
                    antiRejeu = RegistreAntiRejeu(null),
                )
                BusService.preparerSessionPourTest(client)

                val controller = Robolectric.buildActivity(MainActivity::class.java).create().start().resume()
                val activity = controller.get()
                val orderText = MainActivity::class.java.getDeclaredField("orderText").apply { isAccessible = true }.get(activity) as EditText
                val orderStatus = MainActivity::class.java.getDeclaredField("orderStatus").apply { isAccessible = true }.get(activity) as TextView
                val boutons = mutableListOf<Button>()
                fun chercher(v: View) {
                    if (v is Button) boutons += v
                    if (v is ViewGroup) {
                        for (i in 0 until v.childCount) chercher(v.getChildAt(i))
                    }
                }
                chercher(activity.window.decorView)
                val btnOrdre = boutons.first { it.text.toString().contains("Signer (empreinte)", ignoreCase = true) }

                try {
                    client.connect()
                    assertTrue("connexion au 1er broker attendue", connecte1.await(10, TimeUnit.SECONDS))

                    val now = Instant.now()
                    val payload = linkedMapOf<String, Any?>(
                        "v" to 1,
                        "corps" to CanonicalJson.compact(
                            linkedMapOf(
                                "id" to idOrdre,
                                "expire" to LectureStricteProtocole.ecrireDateUtc(now.plusSeconds(300)),
                            ),
                        ),
                        "signature" to linkedMapOf("cert_pem" to "stub", "sig" to "stub"),
                        "chemin" to emptyList<Any>(),
                    )
                    val envoyerMethod = MainActivity::class.java.getDeclaredMethod(
                        "envoyerPayloadOrdreSigne",
                        Map::class.java,
                        String::class.java,
                        String::class.java,
                        String::class.java,
                    ).apply { isAccessible = true }
                    orderText.setText("action critique")
                    envoyerMethod.invoke(activity, payload, idOrdre, "claude@serveur-a", "action critique")

                    assertTrue(
                        "broker1 devait recevoir le PUBLISH de $idOrdre",
                        ordreRecuParBroker1.await(8, TimeUnit.SECONDS),
                    )
                    assertTrue(
                        "A96 : l'incertitude ('envoi non confirmé, il peut encore arriver') doit être annoncée dès la coupure",
                        alerteCoupure.await(6, TimeUnit.SECONDS),
                    )
                    Shadows.shadowOf(android.os.Looper.getMainLooper()).idle()
                    assertTrue(
                        "A96 : l'ordre non confirmé doit rester bloqué",
                        client.aOrdreEnIncertitude(),
                    )
                    val statutEcran = orderStatus.text.toString()
                    assertTrue(
                        "A96 : l'écran doit afficher 'envoi non confirmé, il peut encore arriver' : '$statutEcran'",
                        statutEcran.contains("envoi non confirmé, il peut encore arriver", ignoreCase = true),
                    )

                    btnOrdre.performClick()
                    assertNull(
                        "A96 : impossible de signer un autre ordre après coupure sans PUBACK",
                        ShadowAlertDialog.getLatestAlertDialog(),
                    )

                    assertTrue("reconnexion au 2e broker attendue", reconnexionBroker2.await(10, TimeUnit.SECONDS))
                    Thread.sleep(700L)
                    assertFalse(
                        "A96 : aucun second PUBLISH ne doit partir après reconnexion",
                        secondPublishOrdreDetecte.get(),
                    )
                } finally {
                    Shadows.shadowOf(android.os.Looper.getMainLooper()).idle()
                    controller.destroy()
                    client.disconnectAndWait(1_500L)
                }
            }
        }
    }

    @Test
    fun inscritIncertainDesAvantPublish_etClasseSessionExpiredOuErreurInconnueCommeIncertain() {
        val caApp = TestPki("CA App", "organisation-a")
        val caHl = TestPki("CA HL", "organisation-a")
        val zone = MaZone(
            zoneId = "zone-a",
            nomZone = "Zone A",
            organisationId = "organisation-a",
            nomOrganisation = "Org A",
            caPem = CertificateChainValidator.toPem(listOf(caApp.caCert)),
            caSha256 = CertificateChainValidator.sha256Certificat(caApp.caCert),
            identiteMachine = "mob-a96-u",
            serveurInscriptionUrl = "https://join.exemple.org:8443",
            groupe = RattachementGroupe("principal", TypeControleur.PRINCIPAL, "claude@serveur-a"),
            criticite = NiveauCriticite.STANDARD,
            acces = listOf(AccesPasserelle("127.0.0.1", 8883)),
            inscritLe = "2026-12-20T00:00:00Z",
            confianceJson = TestPki.confianceJsonPourTest("organisation-a", "zone-a", "claude@serveur-a", "standard", caApp.caCert, caHl.caCert),
        )
        val client = BusClient(
            ca = zone.caCertificate(),
            identiteMachine = zone.identiteMachine,
            instance = "i-a96-u",
            listener = {},
            candidates = { emptyList() },
            internet = { InternetAvailability.Unavailable("test") },
            zone = zone,
        )
        val futureEnVol = java.util.concurrent.CompletableFuture<com.hivemq.client.mqtt.mqtt5.message.publish.Mqtt5PublishResult>()
        val mockBuilder = java.lang.reflect.Proxy.newProxyInstance(
            com.hivemq.client.mqtt.mqtt5.message.publish.Mqtt5PublishBuilder.Send.Complete::class.java.classLoader,
            arrayOf(com.hivemq.client.mqtt.mqtt5.message.publish.Mqtt5PublishBuilder.Send.Complete::class.java),
        ) { proxy, m, _ ->
            if (m.name == "send") futureEnVol else proxy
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

        fun payload(id: String) = linkedMapOf<String, Any?>(
            "v" to 1,
            "corps" to CanonicalJson.compact(
                linkedMapOf("id" to id, "expire" to LectureStricteProtocole.ecrireDateUtc(Instant.now().plusSeconds(300))),
            ),
            "signature" to linkedMapOf("cert_pem" to "s", "sig" to "s"),
            "chemin" to emptyList<Any>(),
        )

        // 1) Avant toute réponse (futur encore inachevé), l'ordre est déjà inscrit incertain
        client.attacherClientPourTest(mockClient)
        var done1: String? = "__none__"
        client.sendSignedOrder(payload("ord-en-vol")) { done1 = it }
        assertTrue("l'ordre doit être incertain avant même la fin de publishWith", client.aOrdreEnIncertitude())
        assertTrue(client.etatActuel().aOrdreNonConfirme())

        // 2) MqttSessionExpiredException -> reste incertain !
        futureEnVol.completeExceptionally(com.hivemq.client.mqtt.exceptions.MqttSessionExpiredException("session expiree", RuntimeException()))
        assertTrue("MqttSessionExpiredException = incertain", client.aOrdreEnIncertitude())
        assertTrue("le message d'incertitude doit être rendu : $done1", done1?.contains("envoi non confirmé", ignoreCase = true) == true)

        // 3) Refus certain avant publication (MqttClientStateException) -> retire l'incertitude
        val futureRefus = java.util.concurrent.CompletableFuture<com.hivemq.client.mqtt.mqtt5.message.publish.Mqtt5PublishResult>().apply {
            completeExceptionally(com.hivemq.client.mqtt.exceptions.MqttClientStateException("pas connecte"))
        }
        val mockBuilder2 = java.lang.reflect.Proxy.newProxyInstance(
            com.hivemq.client.mqtt.mqtt5.message.publish.Mqtt5PublishBuilder.Send.Complete::class.java.classLoader,
            arrayOf(com.hivemq.client.mqtt.mqtt5.message.publish.Mqtt5PublishBuilder.Send.Complete::class.java),
        ) { proxy, m, _ ->
            if (m.name == "send") futureRefus else proxy
        } as com.hivemq.client.mqtt.mqtt5.message.publish.Mqtt5PublishBuilder.Send.Complete<*>
        val mockClient2 = java.lang.reflect.Proxy.newProxyInstance(
            com.hivemq.client.mqtt.mqtt5.Mqtt5AsyncClient::class.java.classLoader,
            arrayOf(com.hivemq.client.mqtt.mqtt5.Mqtt5AsyncClient::class.java),
        ) { _, m, _ ->
            when (m.name) {
                "publishWith" -> mockBuilder2
                "getState" -> com.hivemq.client.mqtt.MqttClientState.CONNECTED
                "disconnect" -> java.util.concurrent.CompletableFuture.completedFuture(null)
                else -> null
            }
        } as com.hivemq.client.mqtt.mqtt5.Mqtt5AsyncClient
        client.attacherClientPourTest(mockClient2)
        // Retirer d'abord ord-en-vol via pris
        client.traiterPublicationPourTest(
            java.lang.reflect.Proxy.newProxyInstance(
                com.hivemq.client.mqtt.mqtt5.message.publish.Mqtt5Publish::class.java.classLoader,
                arrayOf(com.hivemq.client.mqtt.mqtt5.message.publish.Mqtt5Publish::class.java),
            ) { _, m, _ ->
                when (m.name) {
                    "getTopic" -> com.hivemq.client.mqtt.datatypes.MqttTopic.of("federation/v1/descente/OU=principal,CN=${zone.cnCertificat}")
                    "getPayloadAsBytes" -> """{"v":1,"pris":["organisation-a/zone-a/ord-en-vol"]}""".toByteArray(Charsets.UTF_8)
                    else -> null
                }
            } as com.hivemq.client.mqtt.mqtt5.message.publish.Mqtt5Publish,
            "organisation-a/passerelle-1",
        )
        assertFalse(client.aOrdreEnIncertitude())
        var done3: String? = null
        client.sendSignedOrder(payload("ord-refus-certain")) { done3 = it }
        assertFalse("MqttClientStateException est un refus certain -> pas d'incertitude", client.aOrdreEnIncertitude())
        assertFalse("pas de message d'incertitude pour un refus certain : $done3", done3?.contains("envoi non confirmé") == true)
    }
}
