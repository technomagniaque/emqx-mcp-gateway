package ca.technomagniaque.agentbus.ui.qt

import org.junit.Assert.assertEquals
import org.junit.Test

class AccentMortTest {

    private val circonflexe = 0x5E
    private val mort = circonflexe or Int.MIN_VALUE
    private val accents = AccentMort { accent, lettre ->
        if (accent == circonflexe && lettre == 'e'.code) 'ê'.code else 0
    }

    @Test
    fun uneLettreSansAccentPasseTelleQuelle() {
        assertEquals('e'.code, accents.composer('e'.code))
    }

    @Test
    fun lAccentSeulNEcritRienPuisSeJointALaLettre() {
        assertEquals(0, accents.composer(mort))
        assertEquals('ê'.code, accents.composer('e'.code))
        assertEquals("l'accent ne sert qu'une fois", 'e'.code, accents.composer('e'.code))
    }

    @Test
    fun uneLettreQuiNePrendPasLAccentResteLisible() {
        accents.composer(mort)
        assertEquals('k'.code, accents.composer('k'.code))
    }

    @Test
    fun majusculeEtEffacerNePerdentPasLAccentEnAttente() {
        accents.composer(mort)
        assertEquals("une touche sans caractère", 0, accents.composer(0))
        assertEquals('ê'.code, accents.composer('e'.code))
    }
}
