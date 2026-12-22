package ca.technomagniaque.agentbus.mqtt

import ca.technomagniaque.agentbus.mqtt.EndpointSelector.Transport
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class EndpointSelectorTest {

    @Test
    fun aucunReseauOuAucunePasserelleRetourneVide() {
        val ep = EndpointSelector.uniqueEndpoint("gw.exemple.org", 8883)
        assertEquals(emptyList<Endpoint>(), EndpointSelector.candidates(Transport.NONE, listOf(ep)))
        assertEquals(emptyList<Endpoint>(), EndpointSelector.candidates(Transport.WIFI, emptyList()))
    }

    @Test
    fun pointDAccesConfigurableToujoursEnMtls() {
        val customDns = EndpointSelector.uniqueEndpoint("  gw.exemple.org  ", 9883)
        assertEquals("gw.exemple.org", customDns.host)
        assertEquals(9883, customDns.port)
        assertTrue(customDns.mutualTls)

        val customV6 = EndpointSelector.uniqueEndpoint("[2001:db8::20]", 8883)
        assertEquals("2001:db8::20", customV6.host)
        assertEquals("[2001:db8::20]:8883 (mTLS)", customV6.label)
        assertTrue(customV6.mutualTls)

        assertEquals(
            listOf(customDns, customV6),
            EndpointSelector.candidates(Transport.WIFI, listOf(customDns, customV6)),
        )
    }

    @Test(expected = IllegalArgumentException::class)
    fun refuseEndpointNonMtls() {
        val nonMtls = Endpoint("gw.exemple.org", 8885, mutualTls = false, label = "clair")
        EndpointSelector.candidates(Transport.WIFI, listOf(nonMtls))
    }

    @Test(expected = IllegalArgumentException::class)
    fun refuseHoteVide() {
        EndpointSelector.uniqueEndpoint("   ", 8883)
    }

    @Test(expected = IllegalArgumentException::class)
    fun refusePortHorsBornes() {
        EndpointSelector.uniqueEndpoint("gw.exemple.org", 70000)
    }

    @Test(expected = IllegalArgumentException::class)
    fun refuseHoteAvecSchemaOuChemin() {
        EndpointSelector.uniqueEndpoint("ssl://gw.exemple.org/test", 8883)
    }
}
