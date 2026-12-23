package ca.technomagniaque.agentbus.mqtt

import ca.technomagniaque.agentbus.tls.TestPki
import com.hivemq.client.mqtt.MqttClientState
import com.hivemq.client.mqtt.mqtt5.Mqtt5AsyncClient
import com.hivemq.client.mqtt.mqtt5.message.publish.Mqtt5PublishBuilder
import com.hivemq.client.mqtt.mqtt5.message.publish.Mqtt5PublishResult
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.lang.reflect.Proxy
import java.util.concurrent.CompletableFuture
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicReference

class BusClientDisconnectTest {

    private fun proxyClient(
        presenceFuture: CompletableFuture<Mqtt5PublishResult>,
        disconnectFuture: CompletableFuture<Void>,
        presenceAppelee: AtomicBoolean = AtomicBoolean(false),
        disconnectAppele: AtomicBoolean = AtomicBoolean(false),
    ): Mqtt5AsyncClient {
        val pubBuilder = Proxy.newProxyInstance(
            Mqtt5AsyncClient::class.java.classLoader,
            arrayOf(
                Mqtt5PublishBuilder.Send::class.java,
                Mqtt5PublishBuilder.Send.Complete::class.java,
            ),
        ) { proxy, method, _ ->
            when (method.name) {
                "send" -> {
                    presenceAppelee.set(true)
                    presenceFuture
                }
                else -> proxy
            }
        }
        return Proxy.newProxyInstance(
            Mqtt5AsyncClient::class.java.classLoader,
            arrayOf(Mqtt5AsyncClient::class.java),
        ) { _, method, _ ->
            when (method.name) {
                "getState" -> MqttClientState.CONNECTED
                "publishWith" -> pubBuilder
                "disconnect" -> {
                    disconnectAppele.set(true)
                    disconnectFuture
                }
                else -> null
            }
        } as Mqtt5AsyncClient
    }

    @Test
    fun a32b_presenceCoupeeNEmpechePasArretPropreDansDelaiTotal() {
        val dernierEtat = AtomicReference(BusState(connection = "connecté"))
        val busClient = BusClient(
            ca = TestPki("CA Test").caCert,
            identiteMachine = "tel-1.example",
            instance = "inst1",
            listener = { dernierEtat.set(it) },
            candidates = { emptyList() },
            internet = { InternetAvailability.Unavailable("test") },
        )
        val presenceAppelee = AtomicBoolean(false)
        val disconnectAppele = AtomicBoolean(false)
        // Présence ne reçoit jamais d'ACK (réseau coupé), disconnect() répond vite
        val presenceBloquee = CompletableFuture<Mqtt5PublishResult>()
        val disconnectOk = CompletableFuture.completedFuture<Void>(null)
        busClient.attacherClientPourTest(proxyClient(presenceBloquee, disconnectOk, presenceAppelee, disconnectAppele))

        val t0 = System.nanoTime()
        val ok = busClient.disconnectAndWait(1_800L)
        val elapsedMs = (System.nanoTime() - t0) / 1_000_000L

        assertTrue("l'envoi de présence vide doit être tenté", presenceAppelee.get())
        assertTrue("c.disconnect() doit être appelé", disconnectAppele.get())
        assertTrue(
            "A32b : l'attente d'accusé présence doit être bien inférieure au délai total pour réussir sur réseau coupé (ok=$ok, durée=${elapsedMs}ms)",
            ok && elapsedMs < 1_500L,
        )
    }

    @Test
    fun a32c_disconnectAndWaitAttendVraimentLeFutureDisconnectEtRefuseSiNonTermine() {
        val dernierEtat = AtomicReference(BusState(connection = "connecté"))
        val busClient = BusClient(
            ca = TestPki("CA Test").caCert,
            identiteMachine = "tel-1.example",
            instance = "inst1",
            listener = { dernierEtat.set(it) },
            candidates = { emptyList() },
            internet = { InternetAvailability.Unavailable("test") },
        )
        val presenceOk = CompletableFuture.completedFuture<Mqtt5PublishResult>(null)
        val disconnectBloque = CompletableFuture<Void>()
        busClient.attacherClientPourTest(proxyClient(presenceOk, disconnectBloque))

        val t0 = System.nanoTime()
        val ok = busClient.disconnectAndWait(250L)
        val elapsedMs = (System.nanoTime() - t0) / 1_000_000L

        assertFalse("A32c : si c.disconnect() ne se termine pas avant la fin du délai, l'arrêt ne doit pas réussir", ok)
        assertTrue("A32c : disconnectAndWait doit avoir attendu au moins le délai demandé (durée=${elapsedMs}ms)", elapsedMs >= 200L)
        assertNotEquals("A32c : ne doit pas annoncer 'déconnecté' si c.disconnect() n'a pas fini", "déconnecté", dernierEtat.get().connection)

        // Une fois que c.disconnect() se termine, un nouvel essai de disconnectAndWait réussit et passe à 'déconnecté'
        disconnectBloque.complete(null)
        assertTrue("Un nouvel essai après complétion réelle de disconnect() doit réussir", busClient.disconnectAndWait(500L))
        assertEquals("déconnecté", dernierEtat.get().connection)
    }
}
