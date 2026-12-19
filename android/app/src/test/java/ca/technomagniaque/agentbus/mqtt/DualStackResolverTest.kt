package ca.technomagniaque.agentbus.mqtt

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.net.Inet4Address
import java.net.Inet6Address
import java.net.InetAddress
import java.net.UnknownHostException

/**
 * Tests JVM de la résolution double pile IPv6 / IPv4 (E2) avec faux résolveur :
 * IPv6 seul, IPv4 seul, double pile, replis, erreurs DNS et littéraux IP.
 */
class DualStackResolverTest {

    private fun v4(vararg octets: Int): Inet4Address =
        InetAddress.getByAddress(ByteArray(4) { octets[it].toByte() }) as Inet4Address

    private fun v6(text: String): Inet6Address =
        InetAddress.getByName(text) as Inet6Address

    @Test
    fun ipv6Seul() {
        val a1 = v6("2001:db8::1")
        val a2 = v6("2001:db8::2")
        val resolver = HostResolver { listOf(a1, a2) }

        val resolved = DualStackResolver.resolveOrdered("broker.example", resolver)

        assertEquals(listOf(a1, a2), resolved)
        assertTrue(resolved.all { it is Inet6Address })
    }

    @Test
    fun ipv4Seul() {
        val a1 = v4(192, 0, 2, 10)
        val a2 = v4(192, 0, 2, 11)
        val resolver = HostResolver { listOf(a1, a2) }

        val resolved = DualStackResolver.resolveOrdered("broker.example", resolver)

        assertEquals(listOf(a1, a2), resolved)
        assertTrue(resolved.all { it is Inet4Address })
    }

    @Test
    fun doublePilePrivilegieIpv6EtEntrelace() {
        val v4a = v4(192, 0, 2, 1)
        val v4b = v4(192, 0, 2, 2)
        val v6a = v6("2001:db8::1")
        val v6b = v6("2001:db8::2")
        val v6c = v6("2001:db8::3")
        // Ordre retourné par le système volontairement IPv4 d'abord.
        val resolver = HostResolver { listOf(v4a, v4b, v6a, v6b, v6c) }

        val resolved = DualStackResolver.resolveOrdered("broker.example", resolver)

        assertEquals(listOf(v6a, v4a, v6b, v4b, v6c), resolved)
    }

    @Test
    fun supprimeLesDoublonsEnPreservantLOrdre() {
        val v4a = v4(192, 0, 2, 1)
        val v6a = v6("2001:db8::1")
        val v6aDup = v6("2001:0db8:0000:0000:0000:0000:0000:0001")
        val resolver = HostResolver { listOf(v4a, v6a, v4a, v6aDup) }

        val resolved = DualStackResolver.resolveOrdered("broker.example", resolver)

        assertEquals(listOf(v6a, v4a), resolved)
    }

    @Test
    fun doublePileRepliVersIpv4SiIpv6Echoue() {
        val v4a = v4(192, 0, 2, 1)
        val v6a = v6("2001:db8::1")
        val resolver = HostResolver { listOf(v4a, v6a) }
        val essayees = mutableListOf<InetAddress>()

        val result = DualStackResolver.connectFirst("broker.example", resolver) { addr ->
            essayees += addr
            if (addr is Inet6Address) null to "ENETUNREACH" else "ok-v4" to null
        }

        assertEquals(listOf(v6a, v4a), essayees)
        val ok = result as DualStackResolver.AttemptResult.Connected
        assertEquals("ok-v4", ok.value)
        assertEquals(v4a, ok.address)
        assertEquals("IPv4", DualStackResolver.familyLabel(ok.address))
    }

    @Test
    fun doublePileReussitDirectementEnIpv6() {
        val v4a = v4(192, 0, 2, 1)
        val v6a = v6("2001:db8::1")
        val resolver = HostResolver { listOf(v4a, v6a) }
        val essayees = mutableListOf<InetAddress>()

        val result = DualStackResolver.connectFirst("broker.example", resolver) { addr ->
            essayees += addr
            "ok-v6" to null
        }

        assertEquals(listOf(v6a), essayees)
        val ok = result as DualStackResolver.AttemptResult.Connected
        assertEquals("ok-v6", ok.value)
        assertEquals(v6a, ok.address)
        assertEquals("IPv6", DualStackResolver.familyLabel(ok.address))
    }

    @Test
    fun doublePileEchoueProprementSiToutesLesFamillesEchouent() {
        val v4a = v4(192, 0, 2, 1)
        val v6a = v6("2001:db8::1")
        val resolver = HostResolver { listOf(v4a, v6a) }

        val result = DualStackResolver.connectFirst<String>("broker.example", resolver) { addr ->
            null to "refusé-${DualStackResolver.familyLabel(addr)}"
        }

        val fail = result as DualStackResolver.AttemptResult.Failed
        assertEquals(2, fail.errors.size)
        // OpenJDK retourne la forme étendue (`2001:db8:0:0:0:0:0:1`), Android compresse (RFC 5952).
        assertTrue("attendu [${v6a.hostAddress}] dans ${fail.errors[0]}", fail.errors[0].contains("[${v6a.hostAddress}]"))
        assertTrue("attendu IPv6 dans ${fail.errors[0]}", fail.errors[0].contains("IPv6"))
        assertTrue("attendu 192.0.2.1 dans ${fail.errors[1]}", fail.errors[1].contains("192.0.2.1"))
        assertTrue("attendu IPv4 dans ${fail.errors[1]}", fail.errors[1].contains("IPv4"))
    }

    @Test
    fun dnsVideEtErreurDnsNeReplientPasSurUneIpv4() {
        val vide = DualStackResolver.connectFirst<String>("broker.example", { emptyList() }) { "jamais" to null }
        assertTrue(vide is DualStackResolver.AttemptResult.Failed)
        assertTrue((vide as DualStackResolver.AttemptResult.Failed).summary().contains("aucune adresse"))

        val err = DualStackResolver.connectFirst<String>("broker.example", {
            throw UnknownHostException("nom inconnu")
        }) { "jamais" to null }
        assertTrue(err is DualStackResolver.AttemptResult.Failed)
        assertTrue((err as DualStackResolver.AttemptResult.Failed).summary().contains("UnknownHostException"))
    }

    @Test
    fun litterauxIpv6EtIpv4SansAppelDns() {
        val resolverInterdit = HostResolver { error("le DNS ne doit pas être appelé pour un littéral IP") }

        val literalV6 = DualStackResolver.resolveOrdered("[2001:db8::42]", resolverInterdit)
        assertEquals(listOf(v6("2001:db8::42")), literalV6)

        val literalV6SansCrochets = DualStackResolver.resolveOrdered("2001:db8::43", resolverInterdit)
        assertEquals(listOf(v6("2001:db8::43")), literalV6SansCrochets)

        val literalV4 = DualStackResolver.resolveOrdered("192.0.2.42", resolverInterdit)
        assertEquals(listOf(v4(192, 0, 2, 42)), literalV4)
    }

    @Test
    fun targetSocketAddressConserveNomSniEtOctetsIp() {
        val ep = Endpoint("hfd092be1bq.sn.mynetname.net", 8883, mutualTls = true, label = "test")
        val targetV6 = v6("2001:db8::7")
        val sockV6 = DualStackResolver.targetSocketAddress(ep, targetV6)
        assertEquals(8883, sockV6.port)
        assertEquals("hfd092be1bq.sn.mynetname.net", sockV6.hostString)
        assertEquals(targetV6.address.toList(), sockV6.address.address.toList())
        assertTrue(sockV6.address is Inet6Address)

        val targetV4 = v4(192, 0, 2, 7)
        val sockV4 = DualStackResolver.targetSocketAddress(ep, targetV4)
        assertEquals(8883, sockV4.port)
        assertEquals("hfd092be1bq.sn.mynetname.net", sockV4.hostString)
        assertEquals(targetV4.address.toList(), sockV4.address.address.toList())
        assertTrue(sockV4.address is Inet4Address)
    }

    @Test
    fun happyEyeballsIpv6SilencieuxBasculeVersIpv4EnMoinsDeDeuxSecondes() {
        val v6a = v6("2001:db8::1")
        val v4a = v4(192, 0, 2, 1)
        val resolver = HostResolver { listOf(v6a, v4a) }
        val v6Cancelled = AtomicBoolean(false)
        val v6Release = CountDownLatch(1)
        val startNs = System.nanoTime()

        val result = DualStackResolver.connectHappyEyeballs(
            host = "broker.example",
            resolver = resolver,
            attemptDelayMs = 250L,
            attemptTimeoutMs = 5_000L,
            attempt = { addr, _, registerCancel ->
                if (addr is Inet6Address) {
                    registerCancel {
                        v6Cancelled.set(true)
                        v6Release.countDown()
                    }
                    // Simule une IPv6 en trou noir qui ne répond jamais.
                    v6Release.await(15, TimeUnit.SECONDS)
                    null to "annulé"
                } else {
                    "ok-v4" to null
                }
            },
        )
        val elapsedMs = (System.nanoTime() - startNs) / 1_000_000L

        val ok = result as DualStackResolver.AttemptResult.Connected
        assertEquals("ok-v4", ok.value)
        assertEquals(v4a, ok.address)
        assertTrue("attendu annulation IPv6", v6Cancelled.get())
        assertTrue("bascule attendue >= 200 ms (départ décalé), mesuré ${elapsedMs} ms", elapsedMs >= 200L)
        assertTrue("bascule attendue < 2000 ms (pas 20 s), mesuré ${elapsedMs} ms", elapsedMs < 2_000L)
    }

    @Test
    fun happyEyeballsIpv6RapideNeLancePasIpv4() {
        val v6a = v6("2001:db8::1")
        val v4a = v4(192, 0, 2, 1)
        val resolver = HostResolver { listOf(v6a, v4a) }
        val v4Calls = AtomicInteger(0)

        val result = DualStackResolver.connectHappyEyeballs(
            host = "broker.example",
            resolver = resolver,
            attemptDelayMs = 250L,
            attemptTimeoutMs = 5_000L,
            attempt = { addr, _, _ ->
                if (addr is Inet6Address) {
                    Thread.sleep(30L)
                    "ok-v6" to null
                } else {
                    v4Calls.incrementAndGet()
                    "ok-v4" to null
                }
            },
        )

        val ok = result as DualStackResolver.AttemptResult.Connected
        assertEquals("ok-v6", ok.value)
        assertEquals(v6a, ok.address)
        assertEquals("IPv4 ne doit pas être lancée si IPv6 réussit avant 250 ms", 0, v4Calls.get())
    }

    @Test
    fun happyEyeballsGardeLePremierQuiReussitEtFermeLAutre() {
        val v6a = v6("2001:db8::1")
        val v4a = v4(192, 0, 2, 1)
        val resolver = HostResolver { listOf(v6a, v4a) }
        val discarded = java.util.concurrent.CopyOnWriteArrayList<String>()
        val discardedLatch = CountDownLatch(1)

        val result = DualStackResolver.connectHappyEyeballs(
            host = "broker.example",
            resolver = resolver,
            attemptDelayMs = 200L,
            attemptTimeoutMs = 5_000L,
            onDiscard = { v ->
                discarded += v
                discardedLatch.countDown()
            },
            attempt = { addr, _, _ ->
                if (addr is Inet6Address) {
                    // Réussit à ~320 ms (avant IPv4 lancée à 200 ms qui prend 250 ms -> ~450 ms).
                    Thread.sleep(320L)
                    "conn-v6" to null
                } else {
                    // Simule une connexion IPv4 qui avait déjà franchi l'annulation et rend un client tardif.
                    val deadline = System.currentTimeMillis() + 250L
                    while (System.currentTimeMillis() < deadline) {
                        try { Thread.sleep(deadline - System.currentTimeMillis()) } catch (_: InterruptedException) { }
                    }
                    "conn-v4" to null
                }
            },
        )

        val ok = result as DualStackResolver.AttemptResult.Connected
        assertEquals("conn-v6", ok.value)
        assertTrue("la connexion IPv4 tardive doit être fermée proprement", discardedLatch.await(2, TimeUnit.SECONDS))
        assertEquals(listOf("conn-v4"), discarded.toList())
    }

    @Test
    fun happyEyeballsBorneLeTempsSiToutesLesAdressesSontSilencieuses() {
        val v6a = v6("2001:db8::1")
        val v4a = v4(192, 0, 2, 1)
        val resolver = HostResolver { listOf(v6a, v4a) }
        val cancelled = AtomicInteger(0)
        val release = CountDownLatch(1)
        val startNs = System.nanoTime()

        val result = DualStackResolver.connectHappyEyeballs<String>(
            host = "broker.example",
            resolver = resolver,
            attemptDelayMs = 100L,
            attemptTimeoutMs = 450L,
            attempt = { _, _, registerCancel ->
                registerCancel {
                    cancelled.incrementAndGet()
                    release.countDown()
                }
                release.await(10, TimeUnit.SECONDS)
                null to "annulé"
            },
        )
        val elapsedMs = (System.nanoTime() - startNs) / 1_000_000L

        assertTrue("échec attendu après expiration", result is DualStackResolver.AttemptResult.Failed)
        val summary = (result as DualStackResolver.AttemptResult.Failed).summary()
        assertTrue("message délai dépassé attendu : $summary", summary.contains("délai dépassé"))
        assertEquals("les deux tentatives doivent être annulées", 2, cancelled.get())
        assertTrue("durée bornée attendue < 2000 ms, mesuré ${elapsedMs} ms", elapsedMs < 2_000L)
    }
}
