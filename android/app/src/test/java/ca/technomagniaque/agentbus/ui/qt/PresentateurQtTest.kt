package ca.technomagniaque.agentbus.ui.qt

import ca.technomagniaque.agentbus.bus.CanonicalJson
import ca.technomagniaque.agentbus.mqtt.BusState
import ca.technomagniaque.agentbus.ui.ResultatEnvoiMessage
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.time.Instant
import java.time.ZoneId

/** § 6, points 4 et 5 : une action refusée ne fait rien, un double appui ne fait qu'une action. */
class PresentateurQtTest {

    private class Effets : EffetsEcran {
        val appels = mutableListOf<String>()
        var resultat: ResultatEnvoiMessage = ResultatEnvoiMessage.Parti("bus-1")
        override fun ouvrirScanner() { appels += "scanner" }
        override fun verifierLien(lien: String) { appels += "lien" }
        override fun verifierCode(adresse: String, code: String) { appels += "code" }
        override fun rejoindre() { appels += "rejoindre" }
        override fun envoyer(adresse: String, zoneCible: String?, texte: String): ResultatEnvoiMessage {
            appels += "envoyer:$adresse:$zoneCible:$texte"
            return resultat
        }
        override fun ouvrirCleOrdres() { appels += "cle" }
        override fun ouvrirAncienneInterface() { appels += "ancienne" }
    }

    private val effets = Effets()
    private val publies = mutableListOf<String>()
    private val p = PresentateurQt(effets, { publies += it }, { Instant.parse("2026-06-15T20:00:00Z") }, { ZoneId.of("UTC") })

    private fun j(vararg champs: Pair<String, Any?>) = CanonicalJson.compact(mapOf("v" to 1, *champs))
    private fun envoi(numero: Int, dest: String = "claude@serveur-a", texte: String = "salut") =
        j("action" to "envoyer_message", "destinataire" to dest, "texte" to texte, "numero" to numero)

    private fun avecZone() {
        p.definirZone(ZoneEssai.zone, null)
        p.definirBus(BusState(connection = "connecté"))
    }

    @Test
    fun actionsRefuseesSansEffet() {
        avecZone()
        publies.clear()
        listOf(null, "", "null", "{\"v\":1", j("action" to "effacer"), j("action" to "scanner_qr", "x" to 1)).forEach {
            assertFalse(p.recevoir(it))
        }
        assertTrue(effets.appels.isEmpty())
        assertTrue(publies.isEmpty())
    }

    @Test
    fun doubleAppuiSurEnvoyerUnSeulMessage() {
        avecZone()
        val n = p.etat().envoi.numero
        assertTrue(p.recevoir(envoi(n)))
        assertFalse(p.recevoir(envoi(n)))
        assertEquals(listOf("envoyer:claude@serveur-a:null:salut"), effets.appels)
        assertEquals(1, p.etat().conversations.single().messages.size)
        assertTrue(p.etat().envoi.reussi)
        assertTrue("un nouvel appui après retour repart", p.recevoir(envoi(p.etat().envoi.numero, texte = "deux")))
    }

    @Test
    fun envoiRefuseGardeLaRaisonEtAucuneBulle() {
        avecZone()
        effets.resultat = ResultatEnvoiMessage.Refuse("envoi impossible : pas connecté")
        p.recevoir(envoi(p.etat().envoi.numero))
        assertFalse(p.etat().envoi.reussi)
        assertEquals("envoi impossible : pas connecté", p.etat().envoi.refus)
        assertTrue(p.etat().conversations.isEmpty())
    }

    @Test
    fun destinataireHorsDeLaListeRefuse() {
        avecZone()
        assertFalse(p.recevoir(envoi(p.etat().envoi.numero, dest = "agent@inconnu")))
        assertTrue(effets.appels.isEmpty())
    }

    @Test
    fun reponseVersUneAutreZonePorteCetteZone() {
        p.definirZone(ZoneEssai.zone, null)
        p.definirBus(BusState(connection = "connecté", inbox = listOf(ZoneEssai.message("1", de = "agent@serveur-c/1", zoneOrigine = "zone-b"))))
        assertTrue(p.recevoir(envoi(p.etat().envoi.numero, dest = "agent@serveur-c · zone-b")))
        assertEquals(listOf("envoyer:agent@serveur-c:zone-b:salut"), effets.appels)
    }

    @Test
    fun doubleAppuiSurRejoindreUneSeuleInscription() {
        p.definirZone(null, null)
        assertFalse("rien à rejoindre avant l'aperçu", p.recevoir(j("action" to "rejoindre", "numero" to 0)))
        assertTrue(p.recevoir(j("action" to "verifier_lien", "lien" to "https://a/join#d=x")))
        assertFalse("une seule vérification à la fois", p.recevoir(j("action" to "verifier_lien", "lien" to "https://a/join#d=x")))
        p.invitationPrete("Rejoindre « Zone A »", "résumé", null)
        val n = p.etat().invitation.numero
        assertTrue(p.recevoir(j("action" to "rejoindre", "numero" to n)))
        assertFalse(p.recevoir(j("action" to "rejoindre", "numero" to n)))
        assertEquals(listOf("lien", "rejoindre"), effets.appels)
    }

    @Test
    fun invitationRefuseeQuandUneZoneExisteOuEstIllisible() {
        avecZone()
        assertFalse(p.recevoir(j("action" to "verifier_lien", "lien" to "https://a/join#d=x")))
        assertFalse(p.recevoir(j("action" to "scanner_qr")))
        p.definirZone(null, "fichier abîmé")
        assertFalse(p.recevoir(j("action" to "scanner_qr")))
        assertTrue(effets.appels.isEmpty())
    }

    @Test
    fun quitterLaZoneEffaceLesMessagesEnvoyes() {
        avecZone()
        p.recevoir(envoi(p.etat().envoi.numero))
        p.definirZone(null, null)
        p.definirZone(ZoneEssai.zone, null)
        assertTrue(p.etat().conversations.isEmpty())
    }

    @Test
    fun publieSeulementSiLEcranChange() {
        avecZone()
        val n = publies.size
        p.definirBus(BusState(connection = "connecté"))
        assertEquals(n, publies.size)
        p.definirAffichage(sombre = true, echelleTexte = 2.0)
        assertEquals(n + 1, publies.size)
    }

    @Test
    fun brouillonReluStrictement() {
        val b = Brouillon(page = "messages", conversation = "claude@serveur-a", texte = "commencé")
        assertEquals(b, Brouillon.lire(b.toJson()))
        assertEquals(Brouillon(), Brouillon.lire(null))
        assertEquals(Brouillon(), Brouillon.lire("{\"v\":1,\"code\":\"ABCD\"}"))
        assertEquals(Brouillon(), Brouillon.lire("{coupé"))
    }
}
