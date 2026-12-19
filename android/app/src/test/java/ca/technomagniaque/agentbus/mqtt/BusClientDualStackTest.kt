package ca.technomagniaque.agentbus.mqtt

import ca.technomagniaque.agentbus.tls.ClientIdentity
import ca.technomagniaque.agentbus.tls.FakeStrongBox
import ca.technomagniaque.agentbus.tls.FakeTlsBroker
import ca.technomagniaque.agentbus.tls.PostQuantumTls
import ca.technomagniaque.agentbus.tls.TestPki
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.net.InetAddress
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import javax.net.ssl.HostnameVerifier

/**
 * Vérifie la couture réelle E1/E2 dans [BusClient] :
 * - refus d'un endpoint sans mTLS lorsque le drapeau de dev est désactivé ;
 * - bascule double pile IPv6 -> IPv4 via faux résolveur jusqu'au faux broker TLS PQ.
 */
class BusClientDualStackTest {

    private val pki = TestPki()
    private val clientCert = pki.client("agent-pixel11pro")
    private val brokers = mutableListOf<FakeTlsBroker>()
    private val clients = mutableListOf<BusClient>()

    @After
    fun close() {
        clients.forEach { it.disconnect() }
        brokers.forEach { it.close() }
    }

    private fun internetReady() = InternetAvailability.Ready(
        InternetAccess(
            identity = ClientIdentity(
                alias = "agent-pixel11pro-tls",
                privateKey = { FakeStrongBox.OpaqueKey(clientCert.keyPair.private) },
                chain = { arrayOf(clientCert.certificate, pki.caCert) },
            ),
            password = "mot-de-passe-de-test".toByteArray(),
            alternateSigner = FakeStrongBox.provider,
        )
    )

    @Test
    fun refuseEndpointSansMtlsQuandDrapeauDevDesactive() {
        val failed = CountDownLatch(1)
        val states = CopyOnWriteArrayList<BusState>()
        val client = BusClient(
            ca = pki.caCert,
            instance = "abc123",
            listener = { s ->
                states += s
                if (s.connection == "échec de connexion") failed.countDown()
            },
            candidates = { listOf(EndpointSelector.LAN) },
            internet = ::internetReady,
            lanHostnameVerifier = HostnameVerifier { _, _ -> false },
            devLegacyLanEnabled = false,
        ).also { clients += it }

        client.connect()
        assertTrue("échec attendu", failed.await(5, TimeUnit.SECONDS))
        val err = states.lastOrNull { it.lastError != null }?.lastError.orEmpty()
        assertTrue("raison E1 attendue, reçu : $err", err.contains("mTLS"))
    }

    @Test
    fun doublePileBasculeDeIpv6EnPanneVersIpv4() {
        val dnsName = "dualstack.test.local"
        val brokerV4 = FakeTlsBroker(pki, pki.server(dnsName), arrayOf(PostQuantumTls.GROUP), needClientAuth = true)
            .also { brokers += it }
        // Utilise un port fermé en IPv6 loopback (::1) : on choisit un port éphémère puis le ferme,
        // ou encore plus déterministe : le broker écoute uniquement sur 127.0.0.1:port, donc ::1:port refuse aussitôt.
        val v6 = InetAddress.getByName("::1")
        val v4 = InetAddress.getByAddress(byteArrayOf(127, 0, 0, 1))
        val logs = CopyOnWriteArrayList<String>()
        val handshakeDone = CountDownLatch(1)
        val client = BusClient(
            ca = pki.caCert,
            instance = "def456",
            listener = {},
            candidates = { listOf(EndpointSelector.uniqueEndpoint(dnsName, brokerV4.port)) },
            internet = ::internetReady,
            lanHostnameVerifier = HostnameVerifier { _, _ -> false },
            log = { line ->
                logs += line
                if (line.contains("[IPv4]") && line.contains("X25519MLKEM768")) handshakeDone.countDown()
            },
            resolver = HostResolver { listOf(v4, v6) },
            devLegacyLanEnabled = false,
        ).also { clients += it }

        client.connect()
        assertTrue("poignée de main IPv4 attendue après échec IPv6, journaux : $logs", handshakeDone.await(15, TimeUnit.SECONDS))
        val r = brokerV4.result.get(15, TimeUnit.SECONDS)
        assertEquals("X25519MLKEM768", r.group)
    }
}
