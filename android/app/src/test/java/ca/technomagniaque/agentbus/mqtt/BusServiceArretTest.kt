package ca.technomagniaque.agentbus.mqtt

import ca.technomagniaque.agentbus.bus.AgentPresence
import ca.technomagniaque.agentbus.bus.BusMessage
import kotlinx.coroutines.flow.MutableStateFlow
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean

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

    @Test
    fun destructionNeBloquePasLeFilPrincipalEtNAnnonceArretQueSiReel() {
        val stateFlow = MutableStateFlow(BusState(connection = "connecté", address = "agent@tel-1.example/abc"))
        val debloquer = CountDownLatch(1)
        val finiLatch = CountDownLatch(1)
        val resultat = AtomicBoolean(true)

        val t0 = System.nanoTime()
        BusService.declencherDestruction(
            courant = stateFlow,
            fermerClient = {
                debloquer.await(2, TimeUnit.SECONDS)
                false // simule dépassement du délai d'arrêt MQTT
            },
            surTermine = { ok ->
                resultat.set(ok)
                finiLatch.countDown()
            },
        )
        val dureeAppelMs = (System.nanoTime() - t0) / 1_000_000L
        assertTrue("A29 : la destruction ne doit pas bloquer le fil appelant (durée=${dureeAppelMs}ms)", dureeAppelMs < 150)

        debloquer.countDown()
        assertTrue(finiLatch.await(2, TimeUnit.SECONDS))
        assertFalse("A29 : un dépassement ne doit pas être signalé comme arrêt réussi", resultat.get())
        assertNotEquals("A29 : ne doit pas annoncer 'déconnecté' si la fermeture a échoué", "déconnecté", stateFlow.value.connection)
        assertTrue(stateFlow.value.lastError.orEmpty().contains("dépassement"))

        // Et lorsque la fermeture réelle réussit en arrière-plan : arrêt annoncé et état vidé
        val okLatch = CountDownLatch(1)
        val okResult = AtomicBoolean(false)
        stateFlow.value = BusState(connection = "connecté", address = "agent@tel-1.example/abc")
        BusService.declencherDestruction(
            courant = stateFlow,
            fermerClient = { true },
            surTermine = { ok -> okResult.set(ok); okLatch.countDown() },
        )
        assertTrue(okLatch.await(2, TimeUnit.SECONDS))
        assertTrue(okResult.get())
        assertEquals("déconnecté", stateFlow.value.connection)
        assertTrue(stateFlow.value.agents.isEmpty())
        assertTrue(stateFlow.value.inbox.isEmpty())
    }
}
