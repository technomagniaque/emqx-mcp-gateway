package ca.technomagniaque.agentbus.mqtt

import ca.technomagniaque.agentbus.bus.AgentPresence
import ca.technomagniaque.agentbus.bus.BusMessage
import ca.technomagniaque.agentbus.tls.TestPki
import kotlinx.coroutines.flow.MutableStateFlow
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger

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

    private fun fauxBusClient(): BusClient = BusClient(
        ca = TestPki("CA Test").caCert,
        identiteMachine = "tel-1.example",
        instance = "inst1",
        listener = {},
        candidates = { emptyList() },
        internet = { InternetAvailability.Unavailable("test") },
    )

    @Test
    fun a31_aucuneNotificationNiEcrasementApresArretOuRedemarrageDeNouvelleGeneration() {
        val notifications = mutableListOf<String>()
        val client = fauxBusClient()

        // A31a : service arrêté -> aucune notification 'déconnecté' ne doit réapparaître
        val gen1 = BusService.preparerSessionPourTest(client)
        BusService.appliquerEtatService(gen1, BusState(connection = "connecté")) { notifications += it }
        notifications.clear()

        val bloquerDestruction = CountDownLatch(1)
        BusService.declencherDestructionPourTest {
            bloquerDestruction.await(2, TimeUnit.SECONDS)
            true
        }
        // Un état reçu après le début d'onDestroy ne doit pas notifier
        BusService.appliquerEtatService(gen1, BusState(connection = "déconnecté")) { notifications += it }
        assertTrue("A31a : aucune notification ne doit être émise après l'arrêt du service, reçu : $notifications", notifications.isEmpty())

        // A31b : si une nouvelle génération démarre pendant la fermeture de l'ancienne,
        // l'ancienne fermeture qui se termine ne doit écraser ni l'état ni l'arrêt de la nouvelle.
        val nouveauClient = fauxBusClient()
        val gen2 = BusService.preparerSessionPourTest(nouveauClient)
        BusService.appliquerEtatService(gen2, BusState(connection = "connecté", address = "agent@nouvelle-gen/1")) {}
        // Un ancien événement tardif émis par la génération 1 est ignoré
        BusService.appliquerEtatService(gen1, BusState(connection = "reconnexion…")) { notifications += it }
        assertTrue("A31b : un client de génération passée ne doit plus notifier", notifications.isEmpty())
        bloquerDestruction.countDown()
        Thread.sleep(100)
        assertEquals("connecté", BusService.state.value.connection)
        assertEquals("agent@nouvelle-gen/1", BusService.state.value.address)
        BusService.reinitialiserEtat()
    }

    @Test
    fun a32a_nouvelEssaiApresEchecArretNeRenvoiePasTrueSansFermetureProuveeDuClient() {
        val client = fauxBusClient()
        BusService.preparerSessionPourTest(client)
        val appelsFermeture = AtomicInteger(0)
        val reussirAuTroisiemeAppel = AtomicBoolean(false)

        // 1er arrêt : échoue (timeout)
        val ok1 = BusService.arreterAvecLatchPourTest(timeoutMs = 1_000L) {
            BusService.declencherDestructionPourTest {
                val n = appelsFermeture.incrementAndGet()
                reussirAuTroisiemeAppel.get() && n >= 3
            }
        }
        assertFalse("1er arrêt en timeout doit échouer", ok1)
        // Laisse le fil d'arrêt de la 1re tentative se terminer complètement
        Thread.sleep(50)

        // 2e essai sans redémarrage : doit retenter la fermeture du client conservé et refuser tant qu'elle échoue
        val ok2 = BusService.arreterAvecLatchPourTest(timeoutMs = 1_000L) {}
        assertEquals("A32a : le 2e essai doit retenter de fermer le client conservé", 2, appelsFermeture.get())
        assertFalse("A32a : le 2e essai ne doit pas renvoyer true tant que le client n'est pas fermé", ok2)

        // 3e essai lorsque l'ancien client finit par se fermer -> réussit enfin
        reussirAuTroisiemeAppel.set(true)
        val ok3 = BusService.arreterAvecLatchPourTest(timeoutMs = 1_000L) {}
        assertEquals(3, appelsFermeture.get())
        assertTrue("A32a : le 3e essai doit réussir une fois le client fermé", ok3)
    }
}
