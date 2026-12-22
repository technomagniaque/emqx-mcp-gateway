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

class PostQuantumTlsTest {

    private val pki = TestPki("Zone Test CA", "Zone Test")
    private val serverCert = pki.server("localhost")
    private val identite = "telephone-test"
    private val client = pki.client(identite)
    private val handshakes = CopyOnWriteArrayList<TlsHandshakeInfo>()
    private val rejections = CopyOnWriteArrayList<String>()
    private val brokers = mutableListOf<FakeTlsBroker>()

    @After
    fun close() = brokers.forEach { it.close() }

    private fun broker(groups: Array<String>, server: TestPki.Issued = serverCert, needClientAuth: Boolean = true) =
        FakeTlsBroker(pki, server, groups, needClientAuth).also { brokers += it }

    private fun access() = InternetAccess(
        identity = ClientIdentity(
            alias = "$identite-tls",
            privateKey = { FakeStrongBox.OpaqueKey(client.keyPair.private) },
            chain = { arrayOf(client.certificate, pki.caCert) },
        ),
        alternateSigner = FakeStrongBox.provider,
    )

    private fun connect(
        host: String,
        port: Int,
        trust: X509Certificate = pki.caCert,
        targetAddress: java.net.InetAddress? = null,
    ): Throwable? {
        val endpoint = Endpoint(host, port, mutualTls = true, label = "test")
        val mqtt = MqttClients.internet(
            endpoint, "$identite-inst", trust, access(),
            onHandshake = { handshakes += it }, onRejected = { rejections += it }, targetAddress = targetAddress,
        )
        return try {
            mqtt.connectWith().cleanStart(true).send().get(20, TimeUnit.SECONDS)
            null
        } catch (e: ExecutionException) {
            e.cause
        } finally {
            mqtt.disconnect()
        }
    }

    @Test
    fun hivemqUtiliseLeContexteInjecteEtNegocieX25519MLKEM768() {
        val b = broker(arrayOf(PostQuantumTls.GROUP))
        val before = FakeStrongBox.signatures.get()
        connect("localhost", b.port)
        val r = b.result.get(20, TimeUnit.SECONDS)

        assertEquals("X25519MLKEM768", r.group)
        assertEquals(setOf("CN=$identite", "O=${pki.organisation}"), r.clientSubject!!.split(",").map { it.trim() }.toSet())
        assertTrue("CertificateVerify signé en NONEwithECDSA", FakeStrongBox.signatures.get() > before)
        assertTrue("CONNECT attendu", r.firstBytes.isNotEmpty() && r.firstBytes[0] == 0x10.toByte())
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
        } catch (_: ExecutionException) {
        }
        assertTrue(handshakes.isEmpty())
    }

    @Test
    fun refuseUnServeurNonSigneParAcDeZone() {
        val intruder = TestPki("Autre AC", "Autre Org")
        val b = FakeTlsBroker(intruder, intruder.server("localhost"), arrayOf(PostQuantumTls.GROUP), needClientAuth = false)
            .also { brokers += it }
        val err = connect("localhost", b.port)
        assertTrue("échec attendu", err != null)
        assertTrue(handshakes.isEmpty())
    }

    @Test
    fun refuseUnNomDHoteQuiNeCorrespondPas() {
        val b = broker(arrayOf(PostQuantumTls.GROUP), needClientAuth = false)
        val err = connect("127.0.0.1", b.port)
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
            .buildAsync()
        try {
            mqtt.connectWith().send().get(20, TimeUnit.SECONDS)
            fail("connexion refusée attendue")
        } catch (_: ExecutionException) {
        } finally {
            mqtt.disconnect()
        }
        val r = b.result.get(20, TimeUnit.SECONDS)
        assertEquals("aucun paquet MQTT reçu", 0, r.firstBytes.size)
    }

    @Test
    fun keyManagerNePresenteQueLIdentiteAttendue() {
        val km = ClientIdentityKeyManager(access().identity, pki.caCert.subjectX500Principal)
        assertEquals("$identite-tls", km.chooseEngineClientAlias(arrayOf("EC"), arrayOf(pki.caCert.subjectX500Principal), null))
        assertEquals("$identite-tls", km.chooseEngineClientAlias(arrayOf("EC"), null, null))
        assertNull(km.chooseEngineClientAlias(arrayOf("EC"), arrayOf(X500Principal("CN=Autre AC")), null))
        assertNull(km.chooseEngineClientAlias(arrayOf("RSA"), null, null))
        assertNull(km.getPrivateKey("autre"))
        assertNull(km.chooseEngineServerAlias("EC", null, null))
        assertEquals(2, km.getCertificateChain("$identite-tls")!!.size)
    }
}
