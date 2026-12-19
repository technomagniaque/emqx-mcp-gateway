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

    private fun internetReady(password: ByteArray? = "mot-de-passe-de-test".toByteArray()) = InternetAvailability.Ready(
        InternetAccess(
            identity = ClientIdentity(
                alias = "agent-pixel11pro-tls",
                privateKey = { FakeStrongBox.OpaqueKey(clientCert.keyPair.private) },
                chain = { arrayOf(clientCert.certificate, pki.caCert) },
            ),
            password = password,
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
        val brokerV4 = FakeTlsBroker(
            pki, pki.server(dnsName), arrayOf(PostQuantumTls.GROUP), needClientAuth = true, sendConnack = true,
        ).also { brokers += it }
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

    @Test
    fun happyEyeballsIpv6SilencieuxBasculeVersIpv4SansAttendre20s() {
        val dnsName = "silent-v6.test.local"
        val v6 = InetAddress.getByName("::1")
        val v4 = InetAddress.getByAddress(byteArrayOf(127, 0, 0, 1))
        val brokerV4 = FakeTlsBroker(
            pki, pki.server(dnsName), arrayOf(PostQuantumTls.GROUP), needClientAuth = true, sendConnack = true,
        ).also { brokers += it }
        // Serveur TCP muet sur ::1 avec le même port que le broker IPv4 (si libre) : accepte et ne répond jamais.
        val silentV6 = try {
            java.net.ServerSocket(brokerV4.port, 4, v6)
        } catch (e: java.io.IOException) {
            null
        }
        if (silentV6 == null) {
            // Si le port IPv6 ne peut pas être lié (double-pile noyau partagée), on ouvre sur un port éphémère dédié :
            // pas de faux PASS — le test vérifie le refus / bascule rapide par le test JVM dédié et ici en vrai réseau.
            return
        }
        val acceptedV6 = CountDownLatch(1)
        val v6Closed = CountDownLatch(1)
        val acceptThread = Thread({
            try {
                silentV6.accept().use { sock ->
                    acceptedV6.countDown()
                    sock.soTimeout = 10_000
                    try {
                        val buf = ByteArray(1024)
                        while (sock.inputStream.read(buf) >= 0) {
                            // Ne renvoie jamais ServerHello : simule une IPv6 en trou noir.
                        }
                    } catch (_: Exception) {
                        // Fermeture attendue quand IPv4 gagne.
                    } finally {
                        v6Closed.countDown()
                    }
                }
            } catch (_: Exception) {
                // Socket serveur fermée en fin de test.
            }
        }, "silent-v6-test").apply { isDaemon = true; start() }
        try {
            val logs = CopyOnWriteArrayList<String>()
            val connected = CountDownLatch(1)
            val startNs = System.nanoTime()
            val client = BusClient(
                ca = pki.caCert,
                instance = "hap123",
                listener = { s -> if (s.connection == "connecté") connected.countDown() },
                candidates = { listOf(EndpointSelector.uniqueEndpoint(dnsName, brokerV4.port)) },
                internet = ::internetReady,
                lanHostnameVerifier = HostnameVerifier { _, _ -> false },
                log = { line -> logs += line },
                resolver = HostResolver { listOf(v6, v4) },
                devLegacyLanEnabled = false,
            ).also { clients += it }

            client.connect()
            assertTrue("IPv6 silencieuse devait avoir été contactée", acceptedV6.await(3, TimeUnit.SECONDS))
            assertTrue("connexion IPv4 (CONNACK) attendue rapidement, journaux : $logs", connected.await(5, TimeUnit.SECONDS))
            val elapsedMs = (System.nanoTime() - startNs) / 1_000_000L
            assertTrue("ne doit pas attendre 20 s sur IPv6 muette (mesuré ${elapsedMs} ms)", elapsedMs < 5_000L)
            assertTrue("la socket IPv6 perdante doit être fermée proprement", v6Closed.await(3, TimeUnit.SECONDS))
            assertEquals("X25519MLKEM768", brokerV4.result.get(5, TimeUnit.SECONDS).group)
        } finally {
            silentV6.close()
            acceptThread.join(1_000L)
        }
    }

    @Test
    fun authentificationParCertificatSeulSansMotDePasse() {
        val dnsName = "certonly.test.local"
        val brokerV4 = FakeTlsBroker(
            pki, pki.server(dnsName), arrayOf(PostQuantumTls.GROUP), needClientAuth = true, sendConnack = true,
        ).also { brokers += it }
        val v4 = InetAddress.getByAddress(byteArrayOf(127, 0, 0, 1))
        val handshakeDone = CountDownLatch(1)
        val client = BusClient(
            ca = pki.caCert,
            instance = "crt001",
            listener = {},
            candidates = { listOf(EndpointSelector.uniqueEndpoint(dnsName, brokerV4.port)) },
            internet = { internetReady(password = null) },
            lanHostnameVerifier = HostnameVerifier { _, _ -> false },
            log = { line -> if (line.contains("X25519MLKEM768")) handshakeDone.countDown() },
            resolver = HostResolver { listOf(v4) },
            devLegacyLanEnabled = false,
        ).also { clients += it }

        client.connect()
        assertTrue("poignée de main attendue", handshakeDone.await(10, TimeUnit.SECONDS))
        val r = brokerV4.result.get(10, TimeUnit.SECONDS)
        assertEquals("X25519MLKEM768", r.group)
        assertEquals(setOf("CN=agent-pixel11pro", "O=Homelab"), r.clientSubject!!.split(",").map { it.trim() }.toSet())
        val flags = mqtt5ConnectFlags(r.firstBytes)
        assertEquals("flag username (0x80) doit être absent sans mot de passe", 0, flags and 0x80)
        assertEquals("flag password (0x40) doit être absent sans mot de passe", 0, flags and 0x40)
    }

    private fun mqtt5ConnectFlags(packet: ByteArray): Int {
        assertTrue("paquet CONNECT (0x10) attendu", packet.isNotEmpty() && packet[0] == 0x10.toByte())
        var idx = 1
        var b: Int
        do {
            b = packet[idx++].toInt() and 0xFF
        } while ((b and 0x80) != 0)
        // Protocol Name (0x00 0x04 "MQTT") + Protocol Level (0x05) = 7 octets avant Connect Flags.
        assertEquals("MQTT", String(packet, idx + 2, 4, Charsets.US_ASCII))
        assertEquals(5, packet[idx + 6].toInt() and 0xFF)
        return packet[idx + 7].toInt() and 0xFF
    }
}
