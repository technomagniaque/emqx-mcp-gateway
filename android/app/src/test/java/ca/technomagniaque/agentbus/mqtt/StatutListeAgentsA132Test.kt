package ca.technomagniaque.agentbus.mqtt

import ca.technomagniaque.agentbus.federation.MaZone
import ca.technomagniaque.agentbus.ui.qt.ZoneEssai
import org.junit.Assert.assertEquals
import org.junit.Test

/** A132 : dans une zone, le téléphone ne s'abonne pas à la présence ; il doit le dire au lieu d'annoncer « aucun ». */
class StatutListeAgentsA132Test {

    private fun statut(zone: MaZone?) = BusClient(
        ca = ZoneEssai.zone.caCertificate(),
        identiteMachine = "mob-1",
        instance = "inst1",
        listener = {},
        candidates = { emptyList() },
        internet = { InternetAvailability.Unavailable("test") },
        zone = zone,
    ).etatActuel().statutListeAgents

    @Test
    fun nonPermiseDansUneZoneEtNonRecueSinon() {
        assertEquals(StatutListeAgents.NON_PERMISE, statut(ZoneEssai.zone))
        assertEquals(StatutListeAgents.NON_RECUE, statut(null))
    }
}
