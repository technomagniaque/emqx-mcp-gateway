package ca.technomagniaque.agentbus.federation

import ca.technomagniaque.agentbus.bus.BusMessage
import ca.technomagniaque.agentbus.bus.CanonicalJson
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.File
import java.time.Instant

class BoiteTailleEtRepriseA85Test {

    @get:Rule
    val tmpDir = TemporaryFolder()

    private fun imbriquer(niveaux: Int): Map<String, Any?> {
        var cur: Map<String, Any?> = linkedMapOf("feuille" to "ok")
        for (i in 2..niveaux) {
            cur = linkedMapOf("n$i" to cur)
        }
        return cur
    }

    private fun msgTest(id: String, text: String, data: Any? = null): BusMessage = BusMessage(
        id = id,
        from = "agent@serveur-a/1",
        to = "agent@telephone-mob1/i1",
        text = text,
        thread = "fil-test",
        replyTo = null,
        data = data,
        sentAt = "2026-12-29T18:00:00Z",
        senderAccount = "organisation-a/passerelle-1",
        signaturePresente = true,
        signatureVerifiee = true,
        receivedAt = "2026-12-29T18:00:01Z",
        organisation = "organisation-a",
        zoneOrigine = "zone-a",
        zoneDestination = "zone-a",
        cheminSauts = 1,
        provenanceNonVerifiee = null,
        expireEpochSec = 1_800_000_000L,
    )

    @Test
    fun boiteDe200Messages2KioEtMessage14NiveauxSurvitAuRedemarrageEtRefuseRejeu() {
        val fichier = File(tmpDir.root, "boite-et-rejeu.json")
        val now = Instant.parse("2026-12-29T18:00:00Z")
        val expire = now.plusSeconds(300)

        val boite1 = BoiteEtAntiRejeu(fichierDisque = fichier, maxMessages = 205)
        val bourrage2K = "A".repeat(2048)

        // 200 messages de 2 Kio
        for (i in 1..200) {
            val id = "msg-2k-%04d".format(i)
            boite1.enregistrerMessageEtRejeu(msgTest(id, "$id-$bourrage2K"), expire, now)
        }

        // Un message avec donnees imbriquées à 14 niveaux (passe la lecture stricte réseau <= 16)
        val donnees14 = imbriquer(14)
        val corpsSimule = CanonicalJson.compact(linkedMapOf("donnees" to donnees14))
        assertTrue(
            "14 niveaux dans donnees doivent passer parseStrictObject réseau",
            CanonicalJson.parseStrictObject(corpsSimule).containsKey("donnees"),
        )
        boite1.enregistrerMessageEtRejeu(msgTest("msg-profond-14", "profond", data = donnees14), expire, now)

        assertEquals(201, boite1.messages().size)
        assertTrue("le fichier doit dépasser 64 Kio : ${fichier.length()}", fichier.length() > 64 * 1024)

        // Redémarrage : nouvelle instance sur le même fichier
        val boite2 = BoiteEtAntiRejeu(fichierDisque = fichier, maxMessages = 205)
        val messagesRelus = boite2.messages()

        assertEquals(
            "A85 : tous les messages (200 x 2 Kio + 14 niveaux) doivent survivre au redémarrage",
            201,
            messagesRelus.size,
        )
        assertEquals("msg-profond-14", messagesRelus.first().id)
        assertNotNull(messagesRelus.first().data)

        // Un rejeu d'un ancien message (y compris du tout premier) doit être refusé
        val err1 = assertThrows(ErreurFederationProtocole::class.java) {
            boite2.enregistrerMessageEtRejeu(msgTest("msg-2k-0001", "rejeu"), expire, now)
        }
        assertEquals("rejeu", err1.code)

        val err14 = assertThrows(ErreurFederationProtocole::class.java) {
            boite2.enregistrerMessageEtRejeu(msgTest("msg-profond-14", "rejeu 14"), expire, now)
        }
        assertEquals("rejeu", err14.code)
    }

    @Test
    fun fichierIllisibleEstGardeDeCoteEtSignaleSansEtreRemplaceEnSilence() {
        val fichier = File(tmpDir.root, "boite-corrompue.json")
        val contenuCorrompu = "{\"v\":1,\"inbox\":[{\"id\":\"tronque"
        fichier.writeText(contenuCorrompu, Charsets.UTF_8)

        val boite = BoiteEtAntiRejeu(fichierDisque = fichier)

        // 1) Le fichier abîmé n'est pas perdu : gardé de côté sur disque
        val copies = tmpDir.root.listFiles { _, name ->
            name.startsWith("boite-corrompue.json") && name != "boite-corrompue.json"
        }.orEmpty()
        assertTrue(
            "A85 : le fichier illisible doit être gardé de côté : ${tmpDir.root.list()?.toList()}",
            copies.any { it.readText(Charsets.UTF_8) == contenuCorrompu },
        )

        // 2) Un avertissement lisible signale que l'historique était illisible
        val msg = boite.avertissementChargement
        assertNotNull("A85 : avertissementChargement doit être renseigné", msg)
        assertFalse(msg.isNullOrBlank())

        // Et le nouveau client remonte bien l'avertissement de stockage dès le démarrage
        val pki = ca.technomagniaque.agentbus.tls.TestPki("CA A85", "Org A85")
        val client = ca.technomagniaque.agentbus.mqtt.BusClient(
            ca = pki.caCert,
            identiteMachine = "mob-a85",
            instance = "i1",
            listener = {},
            candidates = { emptyList() },
            internet = { ca.technomagniaque.agentbus.mqtt.InternetAvailability.Unavailable("test") },
            boitePersistante = boite,
        )
        val etat = ca.technomagniaque.agentbus.mqtt.BusClient::class.java.getDeclaredField("state")
            .apply { isAccessible = true }.get(client) as ca.technomagniaque.agentbus.mqtt.BusState
        assertEquals(msg, etat.avertissementStockage)

        // 3) Enregistrer un nouveau message ensuite ne supprime pas la copie mise de côté
        val now = Instant.parse("2026-12-29T18:00:00Z")
        boite.enregistrerMessageEtRejeu(msgTest("msg-neuf-0001", "neuf"), now.plusSeconds(300), now)
        assertTrue(
            "la copie mise de côté doit toujours exister après l'écriture suivante",
            copies.any { it.exists() && it.readText(Charsets.UTF_8) == contenuCorrompu },
        )
    }
}
