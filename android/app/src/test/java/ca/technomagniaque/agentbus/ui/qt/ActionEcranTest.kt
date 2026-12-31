package ca.technomagniaque.agentbus.ui.qt

import ca.technomagniaque.agentbus.bus.CanonicalJson
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/** § 6, point 4 : liste fermée des actions venues de QML. */
class ActionEcranTest {

    private fun j(vararg champs: Pair<String, Any?>) = CanonicalJson.compact(mapOf("v" to 1, *champs))

    @Test
    fun lesSeptActionsPermises() {
        assertEquals(ActionEcran.ScannerQr, ActionEcran.lire(j("action" to "scanner_qr")))
        assertEquals(ActionEcran.VerifierLien("https://a/join#d=x"), ActionEcran.lire(j("action" to "verifier_lien", "lien" to "https://a/join#d=x")))
        assertEquals(
            ActionEcran.VerifierCode("https://a:8443", "ABCD-EFGH-JKMN-PQRS"),
            ActionEcran.lire(j("action" to "verifier_code", "adresse" to "https://a:8443", "code" to "ABCD-EFGH-JKMN-PQRS")),
        )
        assertEquals(ActionEcran.Rejoindre(3), ActionEcran.lire(j("action" to "rejoindre", "numero" to 3)))
        assertEquals(
            ActionEcran.EnvoyerMessage("agent@b", "salut", 7),
            ActionEcran.lire(j("action" to "envoyer_message", "destinataire" to "agent@b", "texte" to "salut", "numero" to 7)),
        )
        assertEquals(ActionEcran.OuvrirCleOrdres, ActionEcran.lire(j("action" to "ouvrir_cle_ordres")))
        assertEquals(ActionEcran.OuvrirAncienneInterface, ActionEcran.lire(j("action" to "ouvrir_ancienne_interface")))
    }

    @Test
    fun refuseToutLeReste() {
        val refuses = listOf(
            null,
            "",
            "null",
            "[]",
            "{\"v\":1,\"action\":\"rejoin",
            j("action" to "quitter_zone"),
            j("action" to "signer_ordre"),
            j("action" to null),
            j(),
            "{\"action\":\"scanner_qr\"}",
            "{\"v\":2,\"action\":\"scanner_qr\"}",
            j("action" to "scanner_qr", "extra" to 1),
            j("action" to "rejoindre"),
            j("action" to "rejoindre", "numero" to "3"),
            j("action" to "rejoindre", "numero" to -1),
            j("action" to "verifier_lien", "lien" to 5),
            j("action" to "verifier_lien", "lien" to "  "),
            j("action" to "envoyer_message", "destinataire" to "agent@b", "texte" to "x"),
            j("action" to "envoyer_message", "destinataire" to "agent@b", "texte" to "  \n", "numero" to 1),
            "{\"v\":1,\"action\":\"scanner_qr\",\"action\":\"ouvrir_cle_ordres\"}",
        )
        refuses.forEach { assertNull("doit être refusé : $it", ActionEcran.lire(it)) }
    }

    @Test
    fun longueursMaximales() {
        fun lien(n: Int) = ActionEcran.lire(j("action" to "verifier_lien", "lien" to "a".repeat(n)))
        assertTrue(lien(ActionEcran.MAX_LIEN) != null)
        assertNull(lien(ActionEcran.MAX_LIEN + 1))
        fun code(n: Int) = ActionEcran.lire(j("action" to "verifier_code", "adresse" to "https://a", "code" to "A".repeat(n)))
        assertTrue(code(ActionEcran.MAX_CODE) != null)
        assertNull(code(ActionEcran.MAX_CODE + 1))
        fun texte(n: Int) = ActionEcran.lire(j("action" to "envoyer_message", "destinataire" to "a@b", "texte" to "é".repeat(n), "numero" to 0))
        assertTrue(texte(ActionEcran.MAX_TEXTE) != null)
        assertNull(texte(ActionEcran.MAX_TEXTE + 1))
        assertNull(ActionEcran.lire(" ".repeat(ActionEcran.MAX_JSON_OCTETS + 1)))
    }

    @Test
    fun leCodeNApparaitPasDansLesJournaux() {
        assertTrue("ABCD" !in ActionEcran.VerifierCode("https://a", "ABCD-EFGH").toString())
        assertTrue("#d=" !in ActionEcran.VerifierLien("https://a/join#d=x").toString())
    }
}
