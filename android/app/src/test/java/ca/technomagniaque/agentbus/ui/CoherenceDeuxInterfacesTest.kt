package ca.technomagniaque.agentbus.ui

import ca.technomagniaque.agentbus.bus.AgentPresence
import ca.technomagniaque.agentbus.mqtt.BusState
import ca.technomagniaque.agentbus.mqtt.StatutListeAgents
import ca.technomagniaque.agentbus.ui.qt.EntreesEcran
import ca.technomagniaque.agentbus.ui.qt.EtatEcran
import ca.technomagniaque.agentbus.ui.qt.ZoneEssai
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import java.time.Instant
import java.time.ZoneId

/**
 * Vérifie que l'ancienne interface ([MainActivity]) et l'interface Qt ([EtatEcran] + `Textes.qml`)
 * partagent exactement les mêmes règles d'heure locale (A131) et d'états de la liste d'agents (A132).
 */
class CoherenceDeuxInterfacesTest {

    private val textesQml = File("../qt-aar/qml/Textes.qml").readText()

    private fun libelleQmlAgents(code: String): String {
        val m = Regex("""\b$code:\s*"([^"]*)"""").find(textesQml)
            ?: error("libellé QML absent pour statut agents '$code'")
        return m.groupValues[1]
    }

    @Test
    fun etatsListeAgentsIdentiquesDansLesDeuxInterfaces() {
        val present = listOf(AgentPresence("agent@serveur-b/1", "en ligne", "2026-12-30T22:00:00Z"))
        val cas = listOf(
            BusState(connection = "connecté", statutListeAgents = StatutListeAgents.RECUE, agents = emptyList()),
            BusState(connection = "connecté", statutListeAgents = StatutListeAgents.NON_RECUE, agents = emptyList()),
            BusState(connection = "connecté", statutListeAgents = StatutListeAgents.NON_PERMISE, agents = emptyList()),
            BusState(connection = "déconnecté", statutListeAgents = StatutListeAgents.NON_PERMISE, agents = emptyList()),
            BusState(connection = "déconnecté", statutListeAgents = StatutListeAgents.RECUE, agents = present),
            BusState(connection = "connecté", statutListeAgents = StatutListeAgents.RECUE, agents = present),
            BusState(connection = "connecté", statutListeAgents = StatutListeAgents.NON_RECUE, agents = present),
        )
        val maintenant = Instant.parse("2026-12-30T22:05:00Z")
        val fuseau = ZoneId.of("America/Toronto")
        for (bus in cas) {
            val etatQt = EtatEcran.fabriquer(
                EntreesEcran(zone = ZoneEssai.zone, erreurZone = null, bus = bus, fuseau = fuseau, maintenant = maintenant),
            )
            val texteNatif = MainActivity.formaterAgentsEnLigne(bus)
            if (etatQt.statutAgents == "recue") {
                assertTrue("liste présente côté natif pour $bus", texteNatif.contains("agent@serveur-b/1"))
                assertFalse("liste présente côté Qt pour $bus", etatQt.agents.isEmpty())
            } else {
                val texteQt = libelleQmlAgents(etatQt.statutAgents)
                assertEquals("formulation identique pour $bus (statut=${etatQt.statutAgents})", texteQt, texteNatif)
            }
        }
    }

    @Test
    fun heuresLocalesCoherentesEntreLesDeuxInterfaces() {
        val fuseaux = listOf("America/Toronto", "Europe/Paris", "Asia/Tokyo", "UTC")
        val horodatages = listOf(
            "2026-12-30T22:13:04Z",
            "2026-06-15T18:30:00+00:00",
            "2026-12-31T02:30:00Z",
            "2026-11-01T05:59:00Z",
            "2026-11-01T06:01:00Z",
            "2026-03-08T06:59:00Z",
            "2026-03-08T07:01:00Z",
        )
        val maintenant = Instant.parse("2026-12-30T23:00:00Z")
        for (f in fuseaux) {
            val zoneId = ZoneId.of(f)
            for (iso in horodatages) {
                val natif = MainActivity.formaterHeureReceptionLocale(iso, zoneId)
                val hhmmNatif = natif.substring(11, 16)
                val msg = ZoneEssai.message("m", recu = iso)
                val etatQt = EtatEcran.fabriquer(
                    EntreesEcran(
                        zone = ZoneEssai.zone,
                        erreurZone = null,
                        bus = BusState(connection = "connecté", inbox = listOf(msg)),
                        fuseau = zoneId,
                        maintenant = maintenant,
                    ),
                )
                val bulle = etatQt.conversations.single().messages.single()
                assertEquals("HH:mm identique pour $iso en $f", hhmmNatif, bulle.heure)
            }
        }
    }

    @Test
    fun dateMalformeeNeFabriquePas1969DansInterfaceQt() {
        val toronto = ZoneId.of("America/Toronto")
        val msg = ZoneEssai.message("bad", recu = "date-invalide")
        val etatQt = EtatEcran.fabriquer(
            EntreesEcran(
                zone = ZoneEssai.zone,
                erreurZone = null,
                bus = BusState(connection = "connecté", inbox = listOf(msg)),
                fuseau = toronto,
                maintenant = Instant.parse("2026-12-30T23:00:00Z"),
            ),
        )
        val conv = etatQt.conversations.single()
        val bulle = conv.messages.single()
        assertEquals("date invalide : heure vide, jamais 19:00 (EPOCH)", "", bulle.heure)
        assertEquals("date invalide : jour vide, jamais 31 décembre 1969", "", bulle.jour)
        assertEquals("", conv.heure)
        assertEquals("", conv.jour)
        assertEquals("date-invalide", MainActivity.formaterHeureReceptionLocale("date-invalide", toronto))
    }
}
