package ca.technomagniaque.agentbus.ui.qt

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class VieQtTest {

    private val vie = VieQt()

    @Test
    fun qtPeutDemarrerDansUnProcessusNeuf() {
        assertTrue(vie.utilisable)
    }

    @Test
    fun qtNeRepartPasApresLaFinDeSonActivite() {
        vie.activiteDetruite(qtCharge = true, changementConfiguration = false)
        assertFalse(vie.utilisable)
    }

    @Test
    fun unChangementDeConfigurationNArretePasQt() {
        vie.activiteDetruite(qtCharge = true, changementConfiguration = true)
        assertTrue(vie.utilisable)
    }

    @Test
    fun uneActiviteQuiNAPasChargeQtNeChangeRien() {
        vie.activiteDetruite(qtCharge = false, changementConfiguration = false)
        assertTrue(vie.utilisable)
    }

    @Test
    fun unArretEstDefinitifDansLeProcessus() {
        vie.activiteDetruite(qtCharge = true, changementConfiguration = false)
        vie.activiteDetruite(qtCharge = false, changementConfiguration = false)
        vie.activiteDetruite(qtCharge = true, changementConfiguration = true)
        assertFalse(vie.utilisable)
    }
}
