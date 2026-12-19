package ca.technomagniaque.agentbus.tls

import ca.technomagniaque.agentbus.mqtt.Endpoint
import ca.technomagniaque.agentbus.mqtt.InternetAccess
import ca.technomagniaque.agentbus.mqtt.MqttClients
import com.hivemq.client.mqtt.MqttClient
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import java.security.cert.X509Certificate
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.ExecutionException
import java.util.concurrent.TimeUnit
import javax.security.auth.x500.X500Principal

/**
 * Poignée de main TLS 1.3 mTLS post-quantique de bout en bout, **par HiveMQ** (contexte injecté),
 * contre un faux broker Bouncy Castle. La clé client est opaque et ne signe qu'en `NONEwithECDSA`
 * ([FakeStrongBox]) : c'est la situation de la clé StrongBox `agent-pixel11pro-tls`.
 */
class PostQuantumTlsTest {

    private val pki = TestPki()
    private val serverCert = pki.server("localhost")
    private val client = pki.client("agent-pixel11pro")
    private val handshakes = CopyOnWriteArrayList<TlsHandshakeInfo>()
    private val rejections = CopyOnWriteArrayList<String>()
    private val brokers = mutableListOf<FakeTlsBroker>()

    @After
    fun close() = brokers.forEach { it.close() }

    private fun broker(groups: Array<String>, server: TestPki.Issued = serverCert, needClientAuth: Boolean = true) =
        FakeTlsBroker(pki, server, groups, needClientAuth).also { brokers += it }

    private fun access(password: ByteArray? = "mot-de-passe-de-test".toByteArray()) = InternetAccess(
        identity = ClientIdentity(
            alias = "agent-pixel11pro-tls",
            privateKey = { FakeStrongBox.OpaqueKey(client.keyPair.private) },
            chain = { arrayOf(client.certificate, pki.caCert) },
        ),
        password = password,
        alternateSigner = FakeStrongBox.provider,
    )

    /** Connexion MQTT par le chemin de production ([MqttClients.internet]) ; renvoie l'erreur éventuelle. */
    private fun connect(
        host: String,
        port: Int,
        trust: X509Certificate = pki.caCert,
        targetAddress: java.net.InetAddress? = null,
        password: ByteArray? = "mot-de-passe-de-test".toByteArray(),
    ): Throwable? {
        val endpoint = Endpoint(host, port, mutualTls = true, label = "test")
        val mqtt = MqttClients.internet(endpoint, "agent-pixel11pro-test", trust, access(password),
            onHandshake = { handshakes += it }, onRejected = { rejections += it }, targetAddress = targetAddress)
        return try {
            mqtt.connectWith().cleanStart(true).send().get(20, TimeUnit.SECONDS)
            null
        } catch (e: ExecutionException) {
            e.cause
        } finally {
            mqtt.disconnect()
        }
    }

    private fun Throwable.chain() = generateSequence(this) { it.cause }.joinToString(" <- ") { "${it.javaClass.simpleName}: ${it.message}" }

    @Test
    fun hivemqUtiliseLeContexteInjecteEtNegocieX25519MLKEM768() {
        val b = broker(arrayOf(PostQuantumTls.GROUP))
        val before = FakeStrongBox.signatures.get()
        connect("localhost", b.port)   // le faux broker ferme après le CONNECT : échec MQTT attendu
        val r = b.result.get(20, TimeUnit.SECONDS)

        assertEquals("groupe vu par le serveur", "X25519MLKEM768", r.group)
        // Même ensemble d'attributs, quel que soit l'ordre DER (comme CertificateChainValidator).
        assertEquals(setOf("CN=agent-pixel11pro", "O=Homelab"), r.clientSubject!!.split(",").map { it.trim() }.toSet())
        assertTrue("CertificateVerify signé par la clé opaque en NONEwithECDSA", FakeStrongBox.signatures.get() > before)
        // Le premier paquet MQTT (CONNECT, 0x10) n'est parti qu'après la poignée de main hybride, avec le compte.
        assertTrue("CONNECT attendu", r.firstBytes.isNotEmpty() && r.firstBytes[0] == 0x10.toByte())
        assertTrue("compte EMQX dans CONNECT", String(r.firstBytes, Charsets.ISO_8859_1).contains("agent-pixel11pro"))
        assertEquals(1, handshakes.size)
        assertEquals("X25519MLKEM768", handshakes[0].group)
        assertEquals("TLSv1.3", handshakes[0].protocol)
        assertTrue(rejections.isEmpty())
    }

    @Test
    fun refuseUnServeurQuiNeProposeQueX25519() {
        val b = broker(arrayOf("x25519"))
        val err = connect("localhost", b.port)
        assertTrue("échec attendu", err != null)
        try {
            b.result.get(20, TimeUnit.SECONDS)
            fail("le serveur n'aurait pas dû terminer la poignée de main")
        } catch (e: ExecutionException) {
            // pas de groupe commun : handshake_failure
        }
        assertTrue(handshakes.isEmpty())
    }

    @Test
    fun refuseUnServeurNonSigneParHomelabCa() {
        val intruder = TestPki("Autre AC")
        val b = FakeTlsBroker(intruder, intruder.server("localhost"), arrayOf(PostQuantumTls.GROUP), needClientAuth = false)
            .also { brokers += it }
        val err = connect("localhost", b.port)
        assertTrue("échec attendu", err != null)
        assertTrue(handshakes.isEmpty())
    }

    @Test
    fun refuseUnNomDHoteQuiNeCorrespondPas() {
        val b = broker(arrayOf(PostQuantumTls.GROUP), needClientAuth = false)
        val err = connect("127.0.0.1", b.port)   // le certificat ne porte que DNS:localhost
        assertTrue("échec attendu", err != null)
        assertTrue(handshakes.isEmpty())
    }

    @Test
    fun hivemqConnecteAdresseResolueAvecSniDuNomDns() {
        val dnsName = "broker.test.local"
        val b = broker(arrayOf(PostQuantumTls.GROUP), server = pki.server(dnsName))
        val target = java.net.InetAddress.getByAddress(byteArrayOf(127, 0, 0, 1))
        connect(dnsName, b.port, targetAddress = target)
        val r = b.result.get(20, TimeUnit.SECONDS)

        assertEquals("X25519MLKEM768", r.group)
        assertEquals(1, handshakes.size)
        assertEquals(dnsName, handshakes[0].host)
        assertTrue(rejections.isEmpty())
    }

    @Test
    fun hivemqRefuseMauvaisNomMemeSurAdresseResolue() {
        val b = broker(arrayOf(PostQuantumTls.GROUP), server = pki.server("broker.test.local"), needClientAuth = false)
        val target = java.net.InetAddress.getByAddress(byteArrayOf(127, 0, 0, 1))
        val err = connect("autre.test.local", b.port, targetAddress = target)
        assertTrue("échec attendu", err != null)
        assertTrue(handshakes.isEmpty())
    }

    @Test
    fun hivemqConnecteEnIpv6LoopbackAvecSniDuNomDns() {
        val dnsName = "broker-v6.test.local"
        val loopbackV6 = java.net.InetAddress.getByName("::1")
        val b = FakeTlsBroker(pki, pki.server(dnsName), arrayOf(PostQuantumTls.GROUP), needClientAuth = true, bindAddress = loopbackV6)
            .also { brokers += it }
        connect(dnsName, b.port, targetAddress = loopbackV6)
        val r = b.result.get(20, TimeUnit.SECONDS)

        assertEquals("X25519MLKEM768", r.group)
        assertEquals(1, handshakes.size)
        assertEquals(dnsName, handshakes[0].host)
        assertTrue(rejections.isEmpty())
    }

    /**
     * Échec fermé : si HiveMQ utilisait son propre contexte (pile par défaut, sans ML-KEM), le vérificateur
     * refuse la session non confirmée **avant** CONNECT : aucun mot de passe ne part.
     */
    @Test
    fun verificateurRefuseUneSessionNonConfirmee() {
        val b = broker(arrayOf("x25519", PostQuantumTls.GROUP), needClientAuth = false)
        val mqtt = MqttClient.builder().useMqttVersion5().identifier("sans-injection")
            .serverHost("localhost").serverPort(b.port)
            .sslConfig()
                .trustManagerFactory(MqttClients.trustOnly(pki.caCert))
                .hostnameVerifier(PostQuantumTls.CONFIRMED_SESSION_VERIFIER)
                .protocols(listOf("TLSv1.3"))
                .applySslConfig()
            .simpleAuth().username("agent-pixel11pro").password("secret".toByteArray()).applySimpleAuth()
            .buildAsync()
        try {
            mqtt.connectWith().send().get(20, TimeUnit.SECONDS)
            fail("connexion refusée attendue")
        } catch (e: ExecutionException) {
            // attendu
        } finally {
            mqtt.disconnect()
        }
        val r = b.result.get(20, TimeUnit.SECONDS)
        assertEquals("aucun paquet MQTT reçu", 0, r.firstBytes.size)
    }

    @Test
    fun keyManagerNePresenteQueLIdentiteAttendue() {
        val km = ClientIdentityKeyManager(access().identity, pki.caCert.subjectX500Principal)
        assertEquals("agent-pixel11pro-tls", km.chooseEngineClientAlias(arrayOf("EC"), arrayOf(pki.caCert.subjectX500Principal), null))
        assertEquals("agent-pixel11pro-tls", km.chooseEngineClientAlias(arrayOf("EC"), null, null))
        assertNull(km.chooseEngineClientAlias(arrayOf("EC"), arrayOf(X500Principal("CN=Autre AC")), null))
        assertNull(km.chooseEngineClientAlias(arrayOf("RSA"), null, null))
        assertNull(km.getPrivateKey("autre"))
        assertNull(km.chooseEngineServerAlias("EC", null, null))
        assertEquals(2, km.getCertificateChain("agent-pixel11pro-tls")!!.size)
    }

    private fun mqtt5ConnectFlags(packet: ByteArray): Int {
        assertTrue("paquet CONNECT (0x10) attendu", packet.isNotEmpty() && packet[0] == 0x10.toByte())
        var idx = 1
        var b: Int
        do { b = packet[idx++].toInt() and 0xFF } while ((b and 0x80) != 0)
        assertEquals("MQTT", String(packet, idx + 2, 4, Charsets.US_ASCII))
        assertEquals(5, packet[idx + 6].toInt() and 0xFF)
        return packet[idx + 7].toInt() and 0xFF
    }

    @Test
    fun connexionParCertificatSeulSansMotDePasseNiSimpleAuth() {
        val b = broker(arrayOf(PostQuantumTls.GROUP))
        connect("localhost", b.port, password = null)
        val r = b.result.get(20, TimeUnit.SECONDS)

        assertEquals("X25519MLKEM768", r.group)
        assertEquals(setOf("CN=agent-pixel11pro", "O=Homelab"), r.clientSubject!!.split(",").map { it.trim() }.toSet())
        val flags = mqtt5ConnectFlags(r.firstBytes)
        assertEquals("flag username doit être 0", 0, flags and 0x80)
        assertEquals("flag password doit être 0", 0, flags and 0x40)
    }

    @Test
    fun motDePasseVideTraiteCommeCertificatSeul() {
        val b = broker(arrayOf(PostQuantumTls.GROUP))
        connect("localhost", b.port, password = ByteArray(0))
        val r = b.result.get(20, TimeUnit.SECONDS)

        val flags = mqtt5ConnectFlags(r.firstBytes)
        assertEquals("flag username doit être 0", 0, flags and 0x80)
        assertEquals("flag password doit être 0", 0, flags and 0x40)
    }
}
