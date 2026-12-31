package ca.technomagniaque.agentbus.ui

import ca.technomagniaque.agentbus.ui.GeometrieScanner.Taille
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class GeometrieScannerTest {
    @Test
    fun tailleFullHdSinonLaPlusProcheEnDessous() {
        assertEquals(Taille(1920, 1080), GeometrieScanner.choisirTaille(listOf(Taille(4000, 3000), Taille(1920, 1080), Taille(640, 480))))
        assertEquals(Taille(1280, 720), GeometrieScanner.choisirTaille(listOf(Taille(4000, 3000), Taille(1280, 720), Taille(640, 480))))
        assertEquals(Taille(3000, 2000), GeometrieScanner.choisirTaille(listOf(Taille(4000, 3000), Taille(3000, 2000))))
        assertNull(GeometrieScanner.choisirTaille(emptyList()))
    }

    @Test
    fun apercuRemplitEcranSansDeformer() {
        val (sx, sy) = GeometrieScanner.echelles(1080, 2410, Taille(1920, 1080), true)
        assertTrue(sx >= 0.999f && sy >= 0.999f)
        assertEquals(1080f / 1920f, (1080 * sx) / (2410 * sy), 0.001f)
    }

    @Test
    fun pointToucheDansLeRepereDuCapteur() {
        assertEquals(0f to 1f, GeometrieScanner.versCapteur(0f, 0f, 90))
        assertEquals(1f to 0f, GeometrieScanner.versCapteur(1f, 1f, 90))
        assertEquals(1f to 0f, GeometrieScanner.versCapteur(0f, 0f, 270))
        assertEquals(0.5f to 0.5f, GeometrieScanner.versCapteur(0.5f, 0.5f, 180))
    }
}
