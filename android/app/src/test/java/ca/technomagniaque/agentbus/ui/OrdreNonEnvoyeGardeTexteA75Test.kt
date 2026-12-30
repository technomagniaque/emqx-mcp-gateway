package ca.technomagniaque.agentbus.ui

import android.widget.EditText
import android.widget.TextView
import androidx.work.testing.WorkManagerTestInitHelper
import ca.technomagniaque.agentbus.crypto.CertificateChainValidator
import ca.technomagniaque.agentbus.federation.AccesPasserelle
import ca.technomagniaque.agentbus.federation.MaZone
import ca.technomagniaque.agentbus.federation.MaZoneStore
import ca.technomagniaque.agentbus.federation.NiveauCriticite
import ca.technomagniaque.agentbus.federation.RattachementGroupe
import ca.technomagniaque.agentbus.federation.TypeControleur
import ca.technomagniaque.agentbus.mqtt.BusClient
import ca.technomagniaque.agentbus.mqtt.BusService
import ca.technomagniaque.agentbus.mqtt.InternetAvailability
import ca.technomagniaque.agentbus.tls.TestPki
import com.hivemq.client.mqtt.MqttClientState
import com.hivemq.client.mqtt.mqtt5.Mqtt5AsyncClient
import com.hivemq.client.mqtt.mqtt5.message.publish.Mqtt5PublishBuilder
import com.hivemq.client.mqtt.mqtt5.message.publish.Mqtt5PublishResult
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.Robolectric
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.Shadows
import org.robolectric.annotation.Config
import java.lang.reflect.Proxy
import java.time.Instant
import java.util.concurrent.CompletableFuture

/**
 * A75 : lorsque l'envoi d'un ordre échoue (client non connecté, service arrêté ou échec de publication
 * asynchrone), le texte de l'ordre saisi reste conservé dans `orderText` pour éviter toute perte.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35])
class OrdreNonEnvoyeGardeTexteA75Test {

    @Before
    fun init() {
        WorkManagerTestInitHelper.initializeTestWorkManager(RuntimeEnvironment.getApplication())
        BusService.preparerSessionPourTest(null)
    }

    @After
    fun tearDown() {
        BusService.preparerSessionPourTest(null)
    }

    private fun preparerZone(): MaZone {
        val ctx = RuntimeEnvironment.getApplication()
        val caApp = TestPki("CA App", "Org A")
        val caHl = TestPki("CA HL", "Org A")
        val zone = MaZone(
            zoneId = "zone-a",
            nomZone = "Zone A",
            organisationId = "organisation-a",
            nomOrganisation = "Org A",
            caPem = CertificateChainValidator.toPem(listOf(caApp.caCert)),
            caSha256 = CertificateChainValidator.sha256Certificat(caApp.caCert),
            identiteMachine = "mob-a75",
            serveurInscriptionUrl = "https://join.exemple.org:8443",
            groupe = RattachementGroupe("principal", TypeControleur.PRINCIPAL, "claude@serveur-a"),
            criticite = NiveauCriticite.STANDARD,
            acces = listOf(AccesPasserelle("gw.exemple.org", 8883)),
            inscritLe = Instant.now().toString(),
            confianceJson = TestPki.confianceJsonPourTest("organisation-a", "zone-a", "claude@serveur-a", "standard", caApp.caCert, caHl.caCert),
        )
        MaZoneStore(ctx).enregistrerNouvelleZone(zone)
        return zone
    }

    private fun fakeClientAvecFuture(fut: CompletableFuture<Mqtt5PublishResult>): Mqtt5AsyncClient {
        val fakeSend = Proxy.newProxyInstance(
            Mqtt5PublishBuilder.Send.Complete::class.java.classLoader,
            arrayOf(Mqtt5PublishBuilder.Send.Complete::class.java),
        ) { proxy, m, _ ->
            when (m.name) {
                "send" -> fut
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
                "disconnect" -> CompletableFuture.completedFuture(null)
                else -> null
            }
        } as Mqtt5AsyncClient
    }

    @Test
    fun ordreNonEnvoyeQuandClientDeconnecteOuPublicationEnEchecGardeLeTexte() {
        val zone = preparerZone()
        val controller = Robolectric.buildActivity(MainActivity::class.java).create()
        val activity = controller.get()

        val orderTextField = MainActivity::class.java.getDeclaredField("orderText").apply { isAccessible = true }
        val orderStatusField = MainActivity::class.java.getDeclaredField("orderStatus").apply { isAccessible = true }
        val orderText = orderTextField.get(activity) as EditText
        val orderStatus = orderStatusField.get(activity) as TextView

        val method = MainActivity::class.java.getDeclaredMethod(
            "envoyerPayloadOrdreSigne",
            Map::class.java,
            String::class.java,
            String::class.java,
            String::class.java,
        ).apply { isAccessible = true }

        val texteCritique = "verifier disjoncteur principal"
        val payload = mapOf(
            "v" to 1,
            "corps" to """{"id":"ord-a75-1"}""",
            "chemin" to emptyList<Any>(),
        )

        // 1) Client présent dans BusService mais non connecté (current == null) -> garde le texte !
        val clientDeconnecte = BusClient(
            ca = zone.caCertificate(),
            identiteMachine = zone.identiteMachine,
            instance = "i1",
            listener = {},
            candidates = { emptyList() },
            internet = { InternetAvailability.Unavailable("test") },
            zone = zone,
        )
        BusService.preparerSessionPourTest(clientDeconnecte)
        orderText.setText(texteCritique)
        method.invoke(activity, payload, "ord-a75-1", "claude@serveur-a", texteCritique)
        Shadows.shadowOf(android.os.Looper.getMainLooper()).idle()

        assertEquals(
            "A75 : le texte de l'ordre doit être conservé si le client MQTT n'est pas connecté",
            texteCritique,
            orderText.text.toString(),
        )
        assertTrue(orderStatus.text.toString().contains("NON envoyé"))

        // 2) Client connecté mais refus certain avant/pendant PUBACK -> garde le texte et dit « NON envoyé » !
        val futRefusCertain = CompletableFuture<Mqtt5PublishResult>().apply {
            completeExceptionally(com.hivemq.client.mqtt.exceptions.MqttClientStateException("refus publication"))
        }
        clientDeconnecte.attacherClientPourTest(fakeClientAvecFuture(futRefusCertain))
        orderText.setText(texteCritique)
        method.invoke(activity, payload, "ord-a75-2", "claude@serveur-a", texteCritique)
        Shadows.shadowOf(android.os.Looper.getMainLooper()).idle()

        assertEquals(
            "A75 : le texte de l'ordre doit être conservé sur refus certain de publication",
            texteCritique,
            orderText.text.toString(),
        )
        assertTrue(orderStatus.text.toString().contains("NON envoyé"))

        // 2b) Erreur inconnue (incertaine) -> garde également le texte et prévient
        val futIncertain = CompletableFuture<Mqtt5PublishResult>().apply {
            completeExceptionally(RuntimeException("broker coupe"))
        }
        clientDeconnecte.attacherClientPourTest(fakeClientAvecFuture(futIncertain))
        orderText.setText(texteCritique)
        method.invoke(activity, payload, "ord-a75-2b", "claude@serveur-a", texteCritique)
        Shadows.shadowOf(android.os.Looper.getMainLooper()).idle()

        assertEquals(
            "A75 : le texte de l'ordre doit être conservé si l'envoi reste incertain",
            texteCritique,
            orderText.text.toString(),
        )
        assertTrue(orderStatus.text.toString().contains("envoi non confirmé", ignoreCase = true))

        // 3) Succès effectif -> vide orderText
        val fakeResult = Proxy.newProxyInstance(
            Mqtt5PublishResult::class.java.classLoader,
            arrayOf(Mqtt5PublishResult::class.java),
        ) { _, m, _ -> if (m.name == "getError") java.util.Optional.empty<Throwable>() else null } as Mqtt5PublishResult
        clientDeconnecte.attacherClientPourTest(fakeClientAvecFuture(CompletableFuture.completedFuture(fakeResult)))
        orderText.setText(texteCritique)
        method.invoke(activity, payload, "ord-a75-3", "claude@serveur-a", texteCritique)
        Shadows.shadowOf(android.os.Looper.getMainLooper()).idle()

        assertEquals(
            "A75 : le texte de l'ordre est vidé uniquement après confirmation d'envoi",
            "",
            orderText.text.toString(),
        )
        controller.destroy()
    }
}
