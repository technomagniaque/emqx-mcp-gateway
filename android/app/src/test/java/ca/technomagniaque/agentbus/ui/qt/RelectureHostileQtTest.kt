package ca.technomagniaque.agentbus.ui.qt

import ca.technomagniaque.agentbus.bus.AgentPresence
import ca.technomagniaque.agentbus.bus.CanonicalJson
import ca.technomagniaque.agentbus.mqtt.BusState
import ca.technomagniaque.agentbus.mqtt.StatutListeAgents
import ca.technomagniaque.agentbus.ui.MainActivity
import ca.technomagniaque.agentbus.ui.ResultatEnvoiMessage
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.time.Instant
import java.time.ZoneId

/**
 * Relecture sévère et essais hostiles : IPv6, réseau coupé, JSON tronqués/hors bornes,
 * horodatages malformés et masquage de secrets insensible à la casse.
 */
class RelectureHostileQtTest {

    private val toronto = ZoneId.of("America/Toronto")
    private val maintenant = Instant.parse("2026-06-15T20:00:00Z")

    private fun j(vararg champs: Pair<String, Any?>) = CanonicalJson.compact(mapOf("v" to 1, *champs))

    @Test
    fun ipv6AccepteDansActionsEtAfficheDansEtatEcran() {
        val urlIpv6 = "https://[2001:db8::1]:8443"
        val lienIpv6 = "https://[2001:db8::1]:8443/join#d=eyJ0ZXN0IjoxfQ"
        assertEquals(
            ActionEcran.VerifierCode(urlIpv6, "ABCD-EFGH-JKMN-PQRS"),
            ActionEcran.lire(j("action" to "verifier_code", "adresse" to urlIpv6, "code" to "ABCD-EFGH-JKMN-PQRS")),
        )
        assertEquals(
            ActionEcran.VerifierLien(lienIpv6),
            ActionEcran.lire(j("action" to "verifier_lien", "lien" to lienIpv6)),
        )
        val etat = EtatEcran.fabriquer(
            EntreesEcran(
                zone = ZoneEssai.zone,
                erreurZone = null,
                bus = BusState(
                    connection = "connecté",
                    endpoint = "[2001:db8::1]:8883",
                    tls = "TLSv1.3, groupe X25519MLKEM768 (IPv6), certificat client",
                ),
                fuseau = toronto,
                maintenant = maintenant,
            ),
        )
        assertEquals("[2001:db8::1]:8883", etat.connexion["passerelle"])
        assertTrue(etat.connexion["chiffrement"].toString().contains("IPv6"))
    }

    @Test
    fun reseauCoupeEffaceListeAgentsPerimeeEtRefuseEnvoiSansFausseBulle() {
        val stale = listOf(AgentPresence("agent@serveur-b/1", "en ligne", "2026-06-15T19:00:00Z"))
        val busCoupe = BusState(
            connection = "pas de réseau",
            statutListeAgents = StatutListeAgents.RECUE,
            agents = stale,
        )
        val etat = EtatEcran.fabriquer(
            EntreesEcran(zone = ZoneEssai.zone, erreurZone = null, bus = busCoupe, fuseau = toronto, maintenant = maintenant),
        )
        assertEquals("sans_reseau", etat.connexion["code"])
        assertEquals("non_recue", etat.statutAgents)
        assertEquals("Liste pas encore reçue.", MainActivity.formaterAgentsEnLigne(busCoupe))

        var resultat: ResultatEnvoiMessage = ResultatEnvoiMessage.Refuse("envoi impossible : pas de réseau")
        val appels = mutableListOf<String>()
        val pres = PresentateurQt(
            effets = object : EffetsEcran {
                override fun ouvrirScanner() {}
                override fun verifierLien(lien: String) {}
                override fun verifierCode(adresse: String, code: String) {}
                override fun rejoindre() {}
                override fun envoyer(adresse: String, zoneCible: String?, texte: String): ResultatEnvoiMessage {
                    appels += "$adresse:$texte"
                    return resultat
                }
                override fun ouvrirCleOrdres() {}
                override fun ouvrirAncienneInterface() {}
            },
            publier = {},
            horloge = { maintenant },
            fuseau = { toronto },
        )
        pres.definirZone(ZoneEssai.zone, null)
        pres.definirBus(busCoupe)
        val n0 = pres.etat().envoi.numero
        assertTrue(pres.recevoir(j("action" to "envoyer_message", "destinataire" to "claude@serveur-a", "texte" to "hors ligne", "numero" to n0)))
        assertFalse(pres.etat().envoi.reussi)
        assertEquals("envoi impossible : pas de réseau", pres.etat().envoi.refus)
        assertTrue(pres.etat().conversations.isEmpty())

        // Reprise réseau : nouvelle tentative avec le numéro suivant
        resultat = ResultatEnvoiMessage.Parti("bus-reprise")
        pres.definirBus(BusState(connection = "connecté"))
        val n1 = pres.etat().envoi.numero
        assertTrue(pres.recevoir(j("action" to "envoyer_message", "destinataire" to "claude@serveur-a", "texte" to "hors ligne", "numero" to n1)))
        assertTrue(pres.etat().envoi.reussi)
        assertEquals(1, pres.etat().conversations.single().messages.size)
        assertEquals(2, appels.size)
    }

    @Test
    fun entreesHostilesBrouillonEtActionEcranRefusees() {
        // Numéros hors bornes ou mal typés
        assertNull(ActionEcran.lire("""{"v":1,"action":"rejoindre","numero":2147483648}"""))
        assertNull(ActionEcran.lire("""{"v":1,"action":"rejoindre","numero":1.5}"""))
        assertNull(ActionEcran.lire("""{"v":1,"action":"rejoindre","numero":true}"""))
        assertNull(ActionEcran.lire("""{"v":1,"action":"rejoindre","numero":{"a":1}}"""))

        // Brouillons hostiles ou tronqués -> repli sur Brouillon() vide
        val hostiles = listOf(
            """{"v":1,"page":"inconnue","conversation":"","texte":""}""",
            """{"v":1,"page":"../secret","conversation":"","texte":""}""",
            """{"v":1,"page":"messages","conversation":"${"a".repeat(ActionEcran.MAX_DESTINATAIRE + 1)}","texte":""}""",
            """{"v":1,"page":"messages","conversation":"a@b","texte":"${"x".repeat(ActionEcran.MAX_TEXTE + 1)}"}""",
            """{"v":1,"page":{"imbrique":true},"conversation":"","texte":""}""",
            """{"v":1,"page":"messages","page":"accueil","conversation":"","texte":""}""",
            """{"v":1,"page":"messages","conversation":"a@b","texte":"tronqué""",
        )
        hostiles.forEach { assertEquals("brouillon hostile refusé : ${it.take(60)}", Brouillon(), Brouillon.lire(it)) }
    }

    @Test
    fun horodatagesHostilesNePlantentPasEtNeFabriquentPas1969() {
        val cas = listOf("", "   ", "2026-12-30T22:", "2026-12-30T22:00:00+99:99", "+999999999-01-01T00:00:00Z", "2026-12-30T22:00:00Z\u0000")
        for (brut in cas) {
            assertEquals("", HeureLocale.heure(brut, toronto))
            assertEquals("", HeureLocale.jour(brut, toronto, maintenant))
            assertEquals(brut, HeureLocale.horodatageComplet(brut, toronto))
        }
    }

    @Test
    fun secretLienMajusculeEtPemTronqueMasques() {
        val brut = "erreur sur https://[2001:db8::1]:8443/join#D=eyJzZWNyZXQiOjF9 et -----BEGIN CERTIFICATE-----\nMIIBIjANBgkqh"
        val nettoye = TexteSur.technique(brut)
        assertFalse("le secret #D= en majuscules doit être masqué : $nettoye", nettoye.contains("eyJzZWNyZXQ"))
        assertFalse("un PEM tronqué sans END doit être masqué : $nettoye", nettoye.contains("MIIBIjANBgkqh"))
    }
}
