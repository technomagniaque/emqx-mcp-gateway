package ca.technomagniaque.agentbus.mqtt

import ca.technomagniaque.agentbus.tls.ClientIdentity
import ca.technomagniaque.agentbus.tls.FakeStrongBox
import ca.technomagniaque.agentbus.tls.TestPki
import com.hivemq.client.mqtt.MqttClientState
import com.hivemq.client.mqtt.mqtt5.Mqtt5AsyncClient
import com.hivemq.client.mqtt.mqtt5.Mqtt5Client
import com.hivemq.client.mqtt.mqtt5.message.publish.Mqtt5PublishBuilder
import com.hivemq.client.mqtt.mqtt5.message.publish.Mqtt5PublishResult
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.lang.reflect.Proxy
import java.net.InetAddress
import java.util.Collections
import java.util.concurrent.CompletableFuture
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicReference

class BusClientDisconnectTest {

    private fun proxyClient(
        presenceFuture: CompletableFuture<Mqtt5PublishResult>,
        disconnectFuture: CompletableFuture<Void>,
        presenceAppelee: AtomicBoolean = AtomicBoolean(false),
        disconnectAppele: AtomicBoolean = AtomicBoolean(false),
        clientState: MqttClientState = MqttClientState.CONNECTED,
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
                "getState" -> clientState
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

    @Test
    fun a33_nouveauClientApresTimeoutReseauNestPasFermeAvecFuturDeLAncien() {
        val oldDisconnectFuture = CompletableFuture<Void>()
        val oldDisconnectCalled = AtomicBoolean(false)
        val oldClient = proxyClient(
            presenceFuture = CompletableFuture.completedFuture(null),
            disconnectFuture = oldDisconnectFuture,
            disconnectAppele = oldDisconnectCalled,
        )
        val newPresenceCalled = AtomicBoolean(false)
        val newDisconnectCalled = AtomicBoolean(false)
        val newDisconnectFuture = CompletableFuture.completedFuture<Void>(null)
        val newClient = proxyClient(
            presenceFuture = CompletableFuture.completedFuture(null),
            disconnectFuture = newDisconnectFuture,
            presenceAppelee = newPresenceCalled,
            disconnectAppele = newDisconnectCalled,
        )
        val candidateList = AtomicReference(listOf(Endpoint("broker.example", 8883, mutualTls = true, label = "WAN")))
        val busClient = BusClient(
            ca = TestPki("CA Test").caCert,
            identiteMachine = "tel-1.example",
            instance = "inst1",
            listener = {},
            candidates = { candidateList.get() },
            internet = { InternetAvailability.Unavailable("test") },
        )
        busClient.attacherClientPourTest(oldClient)

        // Simule un changement réseau : closeCurrent dépasse 1,5 s sur oldClient puis establish échoue rapidement
        busClient.onNetworkChanged()
        val deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(4)
        while (!oldDisconnectCalled.get() && System.nanoTime() < deadline) {
            Thread.sleep(20)
        }
        assertTrue("oldClient.disconnect() doit être appelé lors de onNetworkChanged", oldDisconnectCalled.get())
        // Attendre que closeCurrent(1500ms) dans onNetworkChanged expire et que establish termine
        Thread.sleep(1_750L)

        // L'ancien futur finit après coup ; entre-temps un nouveau client est attaché
        oldDisconnectFuture.complete(null)
        busClient.attacherClientPourTest(newClient)

        val ok = busClient.disconnectAndWait(500L)
        assertTrue("L'arrêt final quand ancien et nouveau clients sont fermables doit réussir", ok)
        assertTrue("A33 : la présence du nouveau client doit être effacée", newPresenceCalled.get())
        assertTrue("A33 : le nouveau client doit avoir son propre disconnect() appelé", newDisconnectCalled.get())
    }

    @Test
    fun a34_clientDejaDeconnecteCompteCommeFermeSansAppelerDisconnectEnErreur() {
        val dernierEtat = AtomicReference(BusState(connection = "connecté"))
        val busClient = BusClient(
            ca = TestPki("CA Test").caCert,
            identiteMachine = "tel-1.example",
            instance = "inst1",
            listener = { dernierEtat.set(it) },
            candidates = { emptyList() },
            internet = { InternetAvailability.Unavailable("test") },
        )
        // Vrai client HiveMQ 1.3.3 en état DISCONNECTED : c.disconnect() échoue en erreur chez HiveMQ
        val vraiClientDeconnecte = Mqtt5Client.builder()
            .identifier("a34-test")
            .serverHost("127.0.0.1")
            .buildAsync()
        assertEquals(MqttClientState.DISCONNECTED, vraiClientDeconnecte.state)
        busClient.attacherClientPourTest(vraiClientDeconnecte)

        val ok = busClient.disconnectAndWait(400L)
        assertTrue("A34 : un client déjà DISCONNECTED doit compter comme fermé sans erreur", ok)
        assertEquals("déconnecté", dernierEtat.get().connection)
    }

    @Test
    fun a35_arretPendantEstablishInterromptEtAttendExecSansEcritureTardive() {
        val etatsApresArret = Collections.synchronizedList(mutableListOf<BusState>())
        val arretTermine = AtomicBoolean(false)
        val dernierEtat = AtomicReference(BusState())
        val resolveStarted = CountDownLatch(1)
        val resolverLente = HostResolver {
            resolveStarted.countDown()
            val fin = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(400L)
            while (System.nanoTime() < fin) {
                val rest = TimeUnit.NANOSECONDS.toMillis(fin - System.nanoTime()).coerceAtLeast(1L)
                try {
                    Thread.sleep(rest)
                } catch (_: InterruptedException) {
                    // Simule une attente native non interruptible de 400 ms pendant establish()
                }
            }
            listOf(InetAddress.getByName("127.0.0.1"))
        }
        val pki = TestPki("CA Test")
        val clientCert = pki.client("telephone-test")
        val busClientReady = BusClient(
            ca = pki.caCert,
            identiteMachine = "tel-1.example",
            instance = "inst1",
            listener = { s ->
                dernierEtat.set(s)
                if (arretTermine.get()) etatsApresArret.add(s)
            },
            candidates = { listOf(Endpoint("broker.example", 8883, mutualTls = true, label = "WAN")) },
            internet = {
                InternetAvailability.Ready(
                    InternetAccess(
                        identity = ClientIdentity(
                            alias = "telephone-test-tls",
                            privateKey = { FakeStrongBox.OpaqueKey(clientCert.keyPair.private) },
                            chain = { arrayOf(clientCert.certificate, pki.caCert) },
                        ),
                        alternateSigner = FakeStrongBox.provider,
                    )
                )
            },
            resolver = resolverLente,
        )
        busClientReady.connect()
        assertTrue("establish() doit entrer dans la résolution", resolveStarted.await(2, TimeUnit.SECONDS))

        // Budget trop court : establish() n'est pas encore fini -> disconnectAndWait doit refuser
        val okCourt = busClientReady.disconnectAndWait(120L)
        assertFalse("A35 : tant que establish() tourne encore, disconnectAndWait ne doit pas annoncer l'arrêt réussi", okCourt)

        // Une fois establish() achevé, l'arrêt réussit et aucune écriture tardive 'connexion…' n'arrive après
        val okFinal = busClientReady.disconnectAndWait(1_000L)
        arretTermine.set(true)
        assertTrue("A35 : une fois establish() terminé, disconnectAndWait doit réussir", okFinal)
        Thread.sleep(200L)
        assertTrue(
            "A35 : aucune écriture tardive ne doit survenir après disconnectAndWait, reçu : $etatsApresArret",
            etatsApresArret.isEmpty(),
        )
        assertEquals("déconnecté", dernierEtat.get().connection)
    }
}
