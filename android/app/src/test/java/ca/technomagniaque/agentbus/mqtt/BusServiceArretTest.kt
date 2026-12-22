package ca.technomagniaque.agentbus.mqtt

import ca.technomagniaque.agentbus.bus.AgentPresence
import ca.technomagniaque.agentbus.bus.BusMessage
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class BusServiceArretTest {

    @Test
    fun arretServiceRemetEtatAZeroAvecAgentsEtMessagesVides() {
        val etatActif = BusState(
            connection = "connecté",
            address = "agent@tel-1.example/abc",
            endpoint = "gw.exemple.example:8883",
            tls = "TLSv1.3",
            agents = listOf(AgentPresence("claude@coord.example/1", "en ligne", "")),
            inbox = listOf(
                BusMessage(
                    id = "m1",
                    from = "claude@coord.example/1",
                    to = "agent@tel-1.example/*",
                    text = "ancien message",
                    thread = null,
                    replyTo = null,
                    data = null,
                    sentAt = "2026-12-22T20:00:00Z",
                    senderAccount = "coord",
                    signaturePresente = false,
                    receivedAt = "2026-12-22T20:00:00Z",
                )
            ),
            lastError = "erreur",
        )

        val apres = BusService.etatSurArret(etatActif)

        assertEquals("déconnecté", apres.connection)
        assertTrue("A21 : les agents en mémoire doivent être vidés à l'arrêt", apres.agents.isEmpty())
        assertTrue("A21 : la boîte de réception doit être vidée à l'arrêt", apres.inbox.isEmpty())
        assertEquals("", apres.address)
    }
}
