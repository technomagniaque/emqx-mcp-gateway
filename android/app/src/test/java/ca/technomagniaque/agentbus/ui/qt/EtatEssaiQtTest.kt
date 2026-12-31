package ca.technomagniaque.agentbus.ui.qt

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class EtatEssaiQtTest {

    @Test
    fun valeurInitialeContientApiEtAbiSansSecret() {
        val etat = EtatEssaiQt.initial(
            nomApplication = "AgentBus Qt",
            sdkInt = 36,
            abiPrincipale = "arm64-v8a",
        )
        assertEquals("AgentBus Qt", etat.nomApplication)
        assertTrue(etat.valeurKotlin.contains("36"))
        assertTrue(etat.valeurKotlin.contains("arm64-v8a"))
        assertEquals(0, etat.nombreAppuis)
        assertEquals("", etat.etatRetour)
    }

    @Test
    fun enregistrerAppuiIncrementeCompteurEtMetAJourMessage() {
        val e0 = EtatEssaiQt.initial("AgentBus Qt", 36, "arm64-v8a")
        val e1 = e0.enregistrerAppui()
        val e2 = e1.enregistrerAppui()
        assertEquals(0, e0.nombreAppuis)
        assertEquals(1, e1.nombreAppuis)
        assertEquals(2, e2.nombreAppuis)
        assertTrue(e1.etatRetour.contains("1"))
        assertTrue(e2.etatRetour.contains("2"))
    }

    @Test
    fun nomApplicationVideEstNormalise() {
        val etat = EtatEssaiQt.initial("   ", 36, "")
        assertEquals("AgentBus Qt", etat.nomApplication)
        assertTrue(etat.valeurKotlin.contains("inconnue"))
    }

    @Test
    fun repliDeclencheSurErreurOuExceptionUniquement() {
        assertFalse(EtatEssaiQt.doitReplierSurAncienneInterface(statutErreur = false, exception = null))
        assertTrue(EtatEssaiQt.doitReplierSurAncienneInterface(statutErreur = true, exception = null))
        assertTrue(EtatEssaiQt.doitReplierSurAncienneInterface(statutErreur = false, exception = UnsatisfiedLinkError("libQt6Core")))
    }
}
