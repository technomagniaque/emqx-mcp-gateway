package ca.technomagniaque.agentbus.ui

import android.widget.TextView
import androidx.work.testing.WorkManagerTestInitHelper
import ca.technomagniaque.agentbus.bus.AgentPresence
import ca.technomagniaque.agentbus.crypto.CertificateChainValidator
import ca.technomagniaque.agentbus.federation.AccesPasserelle
import ca.technomagniaque.agentbus.federation.MaZone
import ca.technomagniaque.agentbus.federation.NiveauCriticite
import ca.technomagniaque.agentbus.federation.RattachementGroupe
import ca.technomagniaque.agentbus.federation.TypeControleur
import ca.technomagniaque.agentbus.mqtt.BusClient
import ca.technomagniaque.agentbus.mqtt.BusState
import ca.technomagniaque.agentbus.mqtt.Endpoint
import ca.technomagniaque.agentbus.mqtt.InternetAvailability
import ca.technomagniaque.agentbus.mqtt.StatutListeAgents
import ca.technomagniaque.agentbus.tls.TestPki
import ca.technomagniaque.agentbus.tls.TlsHandshakeInfo
import com.hivemq.client.mqtt.mqtt5.Mqtt5AsyncClient
import com.hivemq.client.mqtt.mqtt5.message.publish.Mqtt5PublishBuilder
import com.hivemq.client.mqtt.mqtt5.message.publish.Mqtt5PublishResult
import com.hivemq.client.mqtt.mqtt5.message.subscribe.suback.Mqtt5SubAck
import com.hivemq.client.mqtt.mqtt5.message.subscribe.suback.Mqtt5SubAckReasonCode
import org.junit.Assert.assertEquals
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.Robolectric
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.Config
import java.lang.reflect.Proxy
import java.net.InetAddress
import java.time.Instant
import java.util.concurrent.CompletableFuture

/**
 * A132 : distinguer liste vide, pas encore reçue et non permise par la zone dans l'affichage
 * « Agents en ligne », avec les mêmes formulations que l'interface Qt.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35])
class AgentsEnLigneA132Test {

    @Before
    fun initWorkManager() {
        WorkManagerTestInitHelper.initializeTestWorkManager(RuntimeEnvironment.getApplication())
    }

    private fun rendreAgents(etat: BusState): String {
        val controller = Robolectric.buildActivity(MainActivity::class.java).create()
        try {
            val activity = controller.get()
            val renderMethod = MainActivity::class.java.getDeclaredMethod("render", BusState::class.java)
            renderMethod.isAccessible = true
            renderMethod.invoke(activity, etat)
            val agentsField = MainActivity::class.java.getDeclaredField("agents")
            agentsField.isAccessible = true
            return (agentsField.get(activity) as TextView).text.toString()
        } finally {
            controller.destroy()
        }
    }

    private fun creerZone(): Pair<TestPki, MaZone> {
        val caApp = TestPki("CA App", "Org A")
        val caHl = TestPki("CA HL", "Org A")
        val zone = MaZone(
            zoneId = "zone-a",
            nomZone = "Zone A",
            organisationId = "organisation-a",
            nomOrganisation = "Org A",
            caPem = CertificateChainValidator.toPem(listOf(caApp.caCert)),
            caSha256 = CertificateChainValidator.sha256Certificat(caApp.caCert),
            identiteMachine = "mob-1",
            serveurInscriptionUrl = "https://join.exemple.org:8443",
            groupe = RattachementGroupe("principal", TypeControleur.PRINCIPAL, "claude@serveur-a"),
            criticite = NiveauCriticite.STANDARD,
            acces = listOf(AccesPasserelle("gw.exemple.org", 8883)),
            inscritLe = Instant.now().toString(),
            confianceJson = TestPki.confianceJsonPourTest("organisation-a", "zone-a", "claude@serveur-a", "standard", caApp.caCert, caHl.caCert),
        )
        return caApp to zone
    }

    private fun simulerOnConnected(
        client: BusClient,
        subAckResultat: (String) -> CompletableFuture<Mqtt5SubAck>,
    ) {
        val fakePublishResult = Proxy.newProxyInstance(
            Mqtt5PublishResult::class.java.classLoader,
            arrayOf(Mqtt5PublishResult::class.java),
        ) { _, m, _ -> if (m.name == "getError") java.util.Optional.empty<Throwable>() else null } as Mqtt5PublishResult
        val fakePublish = Proxy.newProxyInstance(
            Mqtt5PublishBuilder.Send.Complete::class.java.classLoader,
            arrayOf(Mqtt5PublishBuilder.Send.Complete::class.java),
        ) { proxy, m, _ -> if (m.name == "send") CompletableFuture.completedFuture(fakePublishResult) else proxy } as Mqtt5PublishBuilder.Send.Complete<*>

        var dernierFiltre = ""
        val fakeSubscribe = Proxy.newProxyInstance(
            Mqtt5AsyncClient.Mqtt5SubscribeAndCallbackBuilder.Start.Complete::class.java.classLoader,
            arrayOf(Mqtt5AsyncClient.Mqtt5SubscribeAndCallbackBuilder.Start.Complete::class.java),
        ) { proxy, m, args ->
            when (m.name) {
                "topicFilter" -> { dernierFiltre = args!![0] as String; proxy }
                "send" -> subAckResultat(dernierFiltre)
                else -> proxy
            }
        } as Mqtt5AsyncClient.Mqtt5SubscribeAndCallbackBuilder.Start.Complete

        val fakeMqtt = Proxy.newProxyInstance(
            Mqtt5AsyncClient::class.java.classLoader,
            arrayOf(Mqtt5AsyncClient::class.java),
        ) { _, m, _ ->
            when (m.name) {
                "subscribeWith" -> fakeSubscribe
                "publishWith" -> fakePublish
                else -> null
            }
        } as Mqtt5AsyncClient

        val onConnected = BusClient::class.java.getDeclaredMethod(
            "onConnected",
            Mqtt5AsyncClient::class.java,
            Endpoint::class.java,
            TlsHandshakeInfo::class.java,
            InetAddress::class.java,
        )
        onConnected.isAccessible = true
        onConnected.invoke(client, fakeMqtt, Endpoint("gw.exemple.org", 8883, true, "local"), null, null)
    }

    private fun subAck(code: Mqtt5SubAckReasonCode): Mqtt5SubAck = Proxy.newProxyInstance(
        Mqtt5SubAck::class.java.classLoader,
        arrayOf(Mqtt5SubAck::class.java),
    ) { _, m, _ -> if (m.name == "getReasonCodes") listOf(code) else null } as Mqtt5SubAck

    @Test
    fun listeNonRecueEtCoupureNeDisentPasAucun() {
        assertEquals(
            "Liste pas encore reçue.",
            rendreAgents(BusState(connection = "déconnecté", agents = emptyList(), statutListeAgents = StatutListeAgents.NON_RECUE)),
        )
        assertEquals(
            "Liste pas encore reçue.",
            rendreAgents(BusState(connection = "connecté", agents = emptyList(), statutListeAgents = StatutListeAgents.NON_RECUE)),
        )
        val presents = listOf(AgentPresence("agent@hote/1", "en ligne", "2026-12-30T22:00:00Z"))
        assertEquals(
            "une liste reçue avant coupure n'est plus à jour",
            "Liste pas encore reçue.",
            rendreAgents(BusState(connection = "déconnecté", agents = presents, statutListeAgents = StatutListeAgents.RECUE)),
        )
    }

    @Test
    fun listeVideNonPermiseEtPresentsAffichentLesBonsMots() {
        assertEquals(
            "Aucun agent n'est en ligne.",
            rendreAgents(BusState(connection = "connecté", agents = emptyList(), statutListeAgents = StatutListeAgents.RECUE)),
        )
        assertEquals(
            "Votre zone ne donne pas cette liste aux téléphones. Vous pouvez quand même écrire à vos agents.",
            rendreAgents(BusState(connection = "connecté", agents = emptyList(), statutListeAgents = StatutListeAgents.NON_PERMISE)),
        )
        assertEquals(
            "Votre zone ne donne pas cette liste aux téléphones. Vous pouvez quand même écrire à vos agents.",
            rendreAgents(BusState(connection = "déconnecté", agents = emptyList(), statutListeAgents = StatutListeAgents.NON_PERMISE)),
        )
        val presents = listOf(AgentPresence("agent@hote/1", "en ligne", "2026-12-30T22:00:00Z"))
        assertEquals(
            "• agent@hote/1  en ligne",
            rendreAgents(BusState(connection = "connecté", agents = presents, statutListeAgents = StatutListeAgents.RECUE)),
        )
    }

    @Test
    fun busClientDistingueZoneNonPermiseEtAbonnementPresence() {
        val (caApp, zone) = creerZone()
        val dansZone = BusClient(
            ca = caApp.caCert,
            identiteMachine = "mob-1",
            instance = "inst1",
            listener = {},
            candidates = { emptyList() },
            internet = { InternetAvailability.Unavailable("test") },
            zone = zone,
        )
        assertEquals(StatutListeAgents.NON_PERMISE, dansZone.etatActuel().statutListeAgents)

        val horsZoneOk = BusClient(
            ca = caApp.caCert,
            identiteMachine = "mob-1",
            instance = "inst1",
            listener = {},
            candidates = { emptyList() },
            internet = { InternetAvailability.Unavailable("test") },
            zone = null,
        )
        assertEquals(StatutListeAgents.NON_RECUE, horsZoneOk.etatActuel().statutListeAgents)
        simulerOnConnected(horsZoneOk) { CompletableFuture.completedFuture(subAck(Mqtt5SubAckReasonCode.GRANTED_QOS_1)) }
        assertEquals(StatutListeAgents.RECUE, horsZoneOk.etatActuel().statutListeAgents)

        val horsZoneRefuse = BusClient(
            ca = caApp.caCert,
            identiteMachine = "mob-1",
            instance = "inst1",
            listener = {},
            candidates = { emptyList() },
            internet = { InternetAvailability.Unavailable("test") },
            zone = null,
        )
        simulerOnConnected(horsZoneRefuse) { filtre ->
            if (filtre.contains("presence")) {
                CompletableFuture.completedFuture(subAck(Mqtt5SubAckReasonCode.NOT_AUTHORIZED))
            } else {
                CompletableFuture.completedFuture(subAck(Mqtt5SubAckReasonCode.GRANTED_QOS_1))
            }
        }
        assertEquals(StatutListeAgents.NON_PERMISE, horsZoneRefuse.etatActuel().statutListeAgents)
    }
}
