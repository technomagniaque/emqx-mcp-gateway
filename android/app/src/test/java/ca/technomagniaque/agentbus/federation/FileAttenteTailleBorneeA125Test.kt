package ca.technomagniaque.agentbus.federation

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.File
import java.time.Instant

/**
 * A125 : la file d'envoi persistée doit rester dans la limite relisible (4 Mio par défaut),
 * même avec une soixantaine de messages de 60 Kio en attente, sans jamais devenir illisible au redémarrage.
 */
class FileAttenteTailleBorneeA125Test {

    @get:Rule
    val tmp = TemporaryFolder()

    @Test
    fun soixanteMessagesDe60KioRestentRelisiblesSansPerdreOrdreEnAttente() {
        val fichier = File(tmp.newFolder("a125"), "agentbus-messages-attente.json")
        val now = Instant.parse("2026-12-30T22:00:00Z")
        val grosPayload = ByteArray(60 * 1024) { 'A'.code.toByte() }
        val ordrePayload = "{\"ordre\":\"important\"}".toByteArray(Charsets.UTF_8)

        val messages = buildList {
            // Un ordre en attente en tête (le plus ancien) : doit être préservé en priorité si éviction.
            add(
                MessageEnAttenteStocke(
                    id = "ordre-prioritaire",
                    topic = "federation/v1/montee/tel-1",
                    payload = ordrePayload,
                    expireA = now.plusSeconds(600),
                    delaiSec = 60L,
                    estOrdre = true,
                    avisPassagerCode = "cle_ordres_inconnue",
                ),
            )
            // 60 messages ordinaires de 60 Kio (~4,8 Mio en base64 > limite 4 Mio).
            for (i in 1..60) {
                add(
                    MessageEnAttenteStocke(
                        id = "msg-$i",
                        topic = "federation/v1/montee/tel-1",
                        payload = grosPayload,
                        expireA = now.plusSeconds(600),
                        delaiSec = 60L,
                        estOrdre = false,
                    ),
                )
            }
        }

        val reg = RegistreMessagesAttente(fichier)
        reg.remplacerActifs(messages, now)

        assertTrue("le fichier persisté doit exister", fichier.isFile)
        assertTrue(
            "la taille sur disque (${fichier.length()} octets) ne doit jamais dépasser 4 Mio",
            fichier.length() <= 4L * 1024L * 1024L,
        )

        // Relire depuis un registre neuf (simule un redémarrage).
        val relu = RegistreMessagesAttente(fichier)
        assertNull("la file relue ne doit pas être signalée illisible : ${relu.avertissementChargement}", relu.avertissementChargement)
        val actifs = relu.actifs(now)
        assertTrue("la file relue doit contenir des messages récents", actifs.isNotEmpty())
        assertTrue(
            "l'ordre signé en attente doit survivre à l'éviction des gros messages ordinaires",
            actifs.any { it.id == "ordre-prioritaire" && it.estOrdre },
        )
        assertEquals("le dernier message récent doit être conservé", "msg-60", actifs.last().id)
    }
}
