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
    fun wifiMaisonLanPuisInternet() =
        assertEquals(listOf(lan, net), EndpointSelector.candidates(Transport.WIFI, listOf("192.168.0.142")))

    @Test
    fun autreWifiInternet() =
        assertEquals(listOf(net), EndpointSelector.candidates(Transport.WIFI, listOf("10.0.0.5", "192.168.1.30")))

    @Test
    fun donnéesMobilesInternet() =
        assertEquals(listOf(net), EndpointSelector.candidates(Transport.CELLULAR, listOf("192.168.0.7")))

    @Test
    fun aucunRéseau() = assertEquals(emptyList<Endpoint>(), EndpointSelector.candidates(Transport.NONE, emptyList()))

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
        assertTrue(net.mutualTls); assertEquals(8883, net.port); assertFalse(lan.mutualTls); assertEquals(8885, lan.port)
    }
}
