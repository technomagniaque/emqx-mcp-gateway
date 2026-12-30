package ca.technomagniaque.agentbus.mqtt

import android.view.View
import android.view.ViewGroup
import android.widget.Button
import android.widget.EditText
import android.widget.TextView
import androidx.work.testing.WorkManagerTestInitHelper
import ca.technomagniaque.agentbus.bus.CanonicalJson
import ca.technomagniaque.agentbus.crypto.CertificateChainValidator
import ca.technomagniaque.agentbus.crypto.KeyAliases
import ca.technomagniaque.agentbus.federation.AccesPasserelle
import ca.technomagniaque.agentbus.federation.LectureStricteProtocole
import ca.technomagniaque.agentbus.federation.MaZone
import ca.technomagniaque.agentbus.federation.MaZoneStore
import ca.technomagniaque.agentbus.federation.NiveauCriticite
import ca.technomagniaque.agentbus.federation.RattachementGroupe
import ca.technomagniaque.agentbus.federation.TypeControleur
import ca.technomagniaque.agentbus.tls.TestPki
import ca.technomagniaque.agentbus.ui.MainActivity
import com.hivemq.client.mqtt.MqttClientState
import com.hivemq.client.mqtt.datatypes.MqttTopic
import com.hivemq.client.mqtt.exceptions.ConnectionClosedException
import com.hivemq.client.mqtt.mqtt5.Mqtt5AsyncClient
import com.hivemq.client.mqtt.mqtt5.message.publish.Mqtt5Publish
import com.hivemq.client.mqtt.mqtt5.message.publish.Mqtt5PublishBuilder
import com.hivemq.client.mqtt.mqtt5.message.publish.Mqtt5PublishResult
import org.junit.After
import org.junit.Assert.assertEquals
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
import org.robolectric.shadows.ShadowToast
import java.lang.reflect.Proxy
import java.time.Clock
import java.time.Duration
import java.time.Instant
import java.time.ZoneOffset
import java.util.concurrent.CompletableFuture
import java.util.concurrent.CopyOnWriteArrayList

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35])
class OrdreEnEchecA84Test {

    @Before
    fun init() {
        WorkManagerTestInitHelper.initializeTestWorkManager(RuntimeEnvironment.getApplication())
        BusService.preparerSessionPourTest(null)
    }

    @After
    fun tearDown() {
        BusService.preparerSessionPourTest(null)
    }

    private fun creerZone(machine: String = "mob-a84"): Pair<MaZone, TestPki> {
        val caApp = TestPki("CA App", "Org A")
        val caHl = TestPki("CA HL", "Org A")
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
            acces = listOf(AccesPasserelle("gw.exemple.org", 8883)),
            inscritLe = "2026-12-20T00:00:00Z",
            confianceJson = TestPki.confianceJsonPourTest("organisation-a", "zone-a", "claude@serveur-a", "standard", caApp.caCert, caHl.caCert),
        )
        return zone to caApp
    }

    private fun fauxClient(
        publications: CopyOnWriteArrayList<String>,
        fut: CompletableFuture<Mqtt5PublishResult>,
    ): Mqtt5AsyncClient {
        var dernierTopic = ""
        val sendBuilder = Proxy.newProxyInstance(
            Mqtt5PublishBuilder.Send.Complete::class.java.classLoader,
            arrayOf(Mqtt5PublishBuilder.Send.Complete::class.java),
        ) { proxy, m, args ->
            when (m.name) {
                "topic" -> {
                    dernierTopic = args?.firstOrNull()?.toString().orEmpty()
                    proxy
                }
                "send" -> {
                    publications += dernierTopic
                    fut
                }
                else -> proxy
            }
        } as Mqtt5PublishBuilder.Send.Complete<*>
        return Proxy.newProxyInstance(
            Mqtt5AsyncClient::class.java.classLoader,
            arrayOf(Mqtt5AsyncClient::class.java),
        ) { _, m, _ ->
            when (m.name) {
                "publishWith" -> sendBuilder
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

    private fun payloadOrdre(id: String, expire: Instant): Map<String, Any?> = linkedMapOf(
        "v" to 1,
        "corps" to CanonicalJson.compact(
            linkedMapOf(
                "id" to id,
                "expire" to LectureStricteProtocole.ecrireDateUtc(expire),
            )
        ),
        "signature" to linkedMapOf("cert_pem" to "stub", "sig" to "stub"),
        "chemin" to emptyList<Any>(),
    )

    @Test
    fun ordreEnEchecNestJamaisRepresenteALaReconnexion() {
        val (zone, _) = creerZone()
        val publications = CopyOnWriteArrayList<String>()
        val etats = CopyOnWriteArrayList<BusState>()
        val client = BusClient(
            ca = zone.caCertificate(),
            identiteMachine = zone.identiteMachine,
            instance = "i1",
            listener = { etats += it },
            candidates = { emptyList() },
            internet = { InternetAvailability.Unavailable("test") },
            zone = zone,
        )

        val futEchec = CompletableFuture<Mqtt5PublishResult>().apply {
            completeExceptionally(RuntimeException("publication refusee"))
        }
        client.attacherClientPourTest(fauxClient(publications, futEchec))

        var errRecue: String? = null
        client.sendSignedOrder(payloadOrdre("ord-a84-echec-1", Instant.now().plusSeconds(300))) { errRecue = it }
        assertTrue("une erreur est attendue : $errRecue", errRecue != null)

        // Simule la reconnexion sur un client sain : zéro renvoi attendu
        publications.clear()
        val futOk = CompletableFuture<Mqtt5PublishResult>()
        client.attacherClientPourTest(fauxClient(publications, futOk))
        val renvoyes = client.representerEnAttentePourTest()

        assertEquals("A84 : un ordre dont la publication a échoué ne doit jamais être représenté", 0, renvoyes)
        assertTrue("A84 : aucun PUBLISH ne doit repartir à la reconnexion : $publications", publications.isEmpty())
        assertTrue("aucun id ne doit rester en file d'attente : ${client.chargerInboxPourTest()}", etats.last().messagesEnAttenteIds.isEmpty())
    }

    @Test
    fun ordrePartiSansConfirmationEmpecheNouvelleSignatureAvantPrisAvisOuExpiration() {
        val ctx = RuntimeEnvironment.getApplication()
        val (zone, _) = creerZone()
        MaZoneStore(ctx).enregistrerNouvelleZone(zone)

        val t0 = Instant.parse("2026-12-29T18:00:00Z")
        var maintenant = t0
        val publications = CopyOnWriteArrayList<String>()
        val client = BusClient(
            ca = zone.caCertificate(),
            identiteMachine = zone.identiteMachine,
            instance = "i1",
            listener = { s ->
                // Propager vers BusService pour que MainActivity voie l'état en direct
                val gen = BusService::class.java.getDeclaredField("generationCourante").apply { isAccessible = true }
                    .get(null) as java.util.concurrent.atomic.AtomicLong
                BusService.appliquerEtatService(gen.get(), s) {}
            },
            candidates = { emptyList() },
            internet = { InternetAvailability.Unavailable("test") },
            zone = zone,
            clock = object : Clock() {
                override fun getZone() = ZoneOffset.UTC
                override fun withZone(zoneId: java.time.ZoneId?) = this
                override fun instant() = maintenant
            },
        )
        BusService.preparerSessionPourTest(client)

        val controller = Robolectric.buildActivity(MainActivity::class.java).create().start().resume()
        val activity = controller.get()
        val orderText = MainActivity::class.java.getDeclaredField("orderText").apply { isAccessible = true }.get(activity) as EditText
        val orderStatus = MainActivity::class.java.getDeclaredField("orderStatus").apply { isAccessible = true }.get(activity) as TextView
        val method = MainActivity::class.java.getDeclaredMethod(
            "envoyerPayloadOrdreSigne",
            Map::class.java,
            String::class.java,
            String::class.java,
            String::class.java,
        ).apply { isAccessible = true }

        val boutons = mutableListOf<Button>()
        fun chercher(v: View) {
            if (v is Button) boutons += v
            if (v is ViewGroup) {
                for (i in 0 until v.childCount) chercher(v.getChildAt(i))
            }
        }
        chercher(activity.window.decorView)
        val btnOrdre = boutons.first { it.text.toString().contains("Signer (empreinte)", ignoreCase = true) }

        // Coupure réseau pendant le vol QoS 1 -> ConnectionClosedException (sans PUBACK)
        val futCoupure = CompletableFuture<Mqtt5PublishResult>().apply {
            completeExceptionally(ConnectionClosedException("socket fermee avant PUBACK"))
        }
        client.attacherClientPourTest(fauxClient(publications, futCoupure))

        val texte = "sauvegarder base"
        val expire = t0.plusSeconds(300)
        orderText.setText(texte)
        method.invoke(activity, payloadOrdre("ord-a84-vol-1", expire), "ord-a84-vol-1", "claude@serveur-a", texte)
        Shadows.shadowOf(android.os.Looper.getMainLooper()).idle()

        // 1) Aucun renvoi automatique à la reconnexion
        publications.clear()
        client.attacherClientPourTest(fauxClient(publications, CompletableFuture()))
        assertEquals(0, client.representerEnAttentePourTest())
        assertTrue(publications.isEmpty())

        // 2) Message explicite à l'écran
        val st = orderStatus.text.toString()
        assertTrue(
            "A84 : doit prévenir « envoi non confirmé, il peut encore arriver » : '$st'",
            st.contains("envoi non confirmé, il peut encore arriver", ignoreCase = true),
        )

        // 3) Impossible de signer de nouveau tant qu'aucun `pris`, avis ou expiration n'est arrivé
        btnOrdre.performClick()
        assertNull(
            "A84 : la signature d'un nouvel ordre doit être bloquée tant que l'incertitude demeure",
            ShadowAlertDialog.getLatestAlertDialog(),
        )
        assertTrue(
            ShadowToast.getTextOfLatestToast().orEmpty().contains("envoi non confirmé, il peut encore arriver", ignoreCase = true) ||
                orderStatus.text.toString().contains("envoi non confirmé, il peut encore arriver", ignoreCase = true),
        )

        // 4) Réception de `pris` pour ord-a84-vol-1 -> libère la signature
        val topicDescente = "federation/v1/descente/OU=principal,CN=${zone.cnCertificat}"
        client.traiterPublicationPourTest(
            fauxPublish(topicDescente, """{"v":1,"pris":["organisation-a/zone-a/ord-a84-vol-1"]}"""),
            deposantConnexion = "organisation-a/passerelle-1",
        )
        Shadows.shadowOf(android.os.Looper.getMainLooper()).idle()

        btnOrdre.performClick()
        val dlg = ShadowAlertDialog.getLatestAlertDialog()
        assertTrue("Après `pris`, le bouton Signer doit de nouveau ouvrir la vérification", dlg != null && dlg.isShowing)
        dlg?.dismiss()
        ShadowAlertDialog.reset()

        // 5) Même scénario levé par un `avis` portant cet id
        client.attacherClientPourTest(fauxClient(publications, futCoupure))
        method.invoke(activity, payloadOrdre("ord-a84-vol-2", expire), "ord-a84-vol-2", "claude@serveur-a", texte)
        Shadows.shadowOf(android.os.Looper.getMainLooper()).idle()

        btnOrdre.performClick()
        assertNull(ShadowAlertDialog.getLatestAlertDialog())

        client.traiterPublicationPourTest(
            fauxPublish(topicDescente, """{"v":1,"avis":{"id":"ord-a84-vol-2","code":"pas_controleur","raison":"ok"}}"""),
            deposantConnexion = "organisation-a/passerelle-1",
        )
        Shadows.shadowOf(android.os.Looper.getMainLooper()).idle()

        btnOrdre.performClick()
        val dlg2 = ShadowAlertDialog.getLatestAlertDialog()
        assertTrue("Après un avis sur l'ordre, on peut signer de nouveau", dlg2 != null && dlg2.isShowing)
        dlg2?.dismiss()
        ShadowAlertDialog.reset()

        // 6) Même scénario levé par l'expiration de l'ordre sans `pris` ni avis
        client.attacherClientPourTest(fauxClient(publications, futCoupure))
        method.invoke(activity, payloadOrdre("ord-a84-vol-3", expire), "ord-a84-vol-3", "claude@serveur-a", texte)
        Shadows.shadowOf(android.os.Looper.getMainLooper()).idle()

        btnOrdre.performClick()
        assertNull(ShadowAlertDialog.getLatestAlertDialog())

        // A108 : la signature reste bloquée pendant les 120 s de tolérance d'horloge après expiration.
        maintenant = expire.plus(Duration.ofSeconds(1))
        btnOrdre.performClick()
        assertNull("Avant expiration + 120 s, la signature doit rester bloquée", ShadowAlertDialog.getLatestAlertDialog())

        maintenant = expire.plus(Duration.ofSeconds(121))
        btnOrdre.performClick()
        val dlg3 = ShadowAlertDialog.getLatestAlertDialog()
        assertTrue("Après expiration + 120 s de l'ordre non confirmé, on peut signer de nouveau", dlg3 != null && dlg3.isShowing)
        dlg3?.dismiss()
        ShadowAlertDialog.reset()

        controller.destroy()
    }
}
