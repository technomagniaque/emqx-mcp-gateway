package ca.technomagniaque.agentbus.ui.qt

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class VieQtTest {

    private val vie = VieQt()

    @Test
    fun qtPeutDemarrerDansUnProcessusNeuf() {
        assertTrue(vie.reserver())
    }

    @Test
    fun qtNeRepartPasApresLaFinDeSonActivite() {
        vie.reserver()
        vie.liberer(changementConfiguration = false)
        assertFalse(vie.reserver())
    }

    @Test
    fun unChangementDeConfigurationNArretePasQt() {
        vie.reserver()
        vie.liberer(changementConfiguration = true)
        assertTrue(vie.reserver())
    }

    @Test
    fun uneDeuxiemeActiviteNePeutPasPorterQtEnMemeTemps() {
        vie.reserver()
        assertFalse(vie.reserver())
    }

    @Test
    fun laDeuxiemeActiviteRefuseeNeLiberePasLaPremiere() {
        vie.reserver()
        vie.reserver()
        assertFalse(vie.reserver())
    }

    @Test
    fun unArretEstDefinitifDansLeProcessus() {
        vie.reserver()
        vie.liberer(changementConfiguration = false)
        vie.liberer(changementConfiguration = true)
        assertFalse(vie.reserver())
    }
}
