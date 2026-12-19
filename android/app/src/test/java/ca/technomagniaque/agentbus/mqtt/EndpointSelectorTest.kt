package ca.technomagniaque.agentbus.mqtt

import ca.technomagniaque.agentbus.mqtt.EndpointSelector.Transport
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class EndpointSelectorTest {
    private val lan = EndpointSelector.LAN
    private val net = EndpointSelector.INTERNET

    @Test
    fun adresseUniqueMtlsSurTousLesReseauxParDefaut() {
        // E1 : même sur le Wi-Fi/Ethernet 192.168.0.x, jamais de 8885 anonyme par défaut.
        assertEquals(listOf(net), EndpointSelector.candidates(Transport.WIFI, listOf("192.168.0.142")))
        assertEquals(listOf(net), EndpointSelector.candidates(Transport.ETHERNET, listOf("192.168.0.50")))
        assertEquals(listOf(net), EndpointSelector.candidates(Transport.VPN, listOf("192.168.0.10")))
        assertEquals(listOf(net), EndpointSelector.candidates(Transport.CELLULAR, listOf("192.168.0.7")))
        assertEquals(listOf(net), EndpointSelector.candidates(Transport.WIFI, listOf("10.0.0.5", "192.168.1.30")))
        assertTrue(EndpointSelector.DEV_LEGACY_LAN_ENABLED.not())
    }

    @Test
    fun cheminLan8885ConserveDerriereDrapeauDev() {
        assertEquals(
            listOf(lan, net),
            EndpointSelector.candidates(Transport.WIFI, listOf("192.168.0.142"), devLegacyLanEnabled = true),
        )
        assertEquals(
            listOf(net),
            EndpointSelector.candidates(Transport.CELLULAR, listOf("192.168.0.7"), devLegacyLanEnabled = true),
        )
    }

    @Test
    fun aucunReseau() = assertEquals(emptyList<Endpoint>(), EndpointSelector.candidates(Transport.NONE, emptyList()))

    @Test
    fun pointDAccesConfigurableToujoursEnMtls() {
        val customDns = EndpointSelector.uniqueEndpoint("  mqtt.example.org  ", 9883)
        assertEquals("mqtt.example.org", customDns.host)
        assertEquals(9883, customDns.port)
        assertTrue(customDns.mutualTls)

        val customV6 = EndpointSelector.uniqueEndpoint("[2001:db8::20]", 8883)
        assertEquals("2001:db8::20", customV6.host)
        assertEquals("[2001:db8::20]:8883 (mTLS)", customV6.label)
        assertTrue(customV6.mutualTls)

        assertEquals(
            listOf(customDns),
            EndpointSelector.candidates(Transport.WIFI, listOf("192.168.0.142"), endpoint = customDns),
        )
    }

    @Test(expected = IllegalArgumentException::class)
    fun refuseEndpointNonMtlsDansUnique() {
        EndpointSelector.candidates(Transport.WIFI, emptyList(), endpoint = lan)
    }

    @Test(expected = IllegalArgumentException::class)
    fun refuseHoteVide() {
        EndpointSelector.uniqueEndpoint("   ", 8883)
    }

    @Test(expected = IllegalArgumentException::class)
    fun refusePortHorsBornes() {
        EndpointSelector.uniqueEndpoint("mqtt.example.org", 70000)
    }

    @Test(expected = IllegalArgumentException::class)
    fun refuseHoteAvecSchemaOuChemin() {
        EndpointSelector.uniqueEndpoint("ssl://mqtt.example.org/test", 8883)
    }

    @Test
    fun adresses() {
        assertTrue(EndpointSelector.isHomeAddress("192.168.0.1"))
        assertFalse(EndpointSelector.isHomeAddress("192.168.0.255"))
        assertFalse(EndpointSelector.isHomeAddress("192.168.00.1"))
        assertFalse(EndpointSelector.isHomeAddress("192.168.0.x"))
        assertFalse(EndpointSelector.isHomeAddress("192.168.10.4"))
    }

    @Test
    fun internetEnMtls() {
        assertTrue(net.mutualTls); assertEquals(8883, net.port); assertEquals("hfd092be1bq.sn.mynetname.net", net.host)
        assertFalse(lan.mutualTls); assertEquals(8885, lan.port)
    }
}
