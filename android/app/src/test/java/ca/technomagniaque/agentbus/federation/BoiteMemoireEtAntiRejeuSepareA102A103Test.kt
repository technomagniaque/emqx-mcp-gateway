package ca.technomagniaque.agentbus.federation

import ca.technomagniaque.agentbus.bus.BusMessage
import ca.technomagniaque.agentbus.bus.CanonicalJson
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.File
import java.time.Instant

object WorkerBoite128MoA102 {
    @JvmStatic
    fun main(args: Array<String>) {
        val fichier = File(args[0])
        val now = Instant.parse("2026-12-29T18:00:00Z")
        val expire = now.plusSeconds(600)
        // 60 Kio de [0,0,0,...] (~30 000 zéros = ~60 Kio JSON)
        val payloadZerosJson = buildString(60_020) {
            append('[')
            repeat(29_999) { append("0,") }
            append("0]")
        }
        val boite1 = BoiteEtAntiRejeu(fichierDisque = fichier)
        for (i in 1..200) {
            val id = "msg-60k-%04d".format(i)
            val dataPourMsg = CanonicalJson.parse(payloadZerosJson)
            val msg = BusMessage(
                id = id,
                from = "agent@serveur-a/1",
                to = "telephone@mob1/i1",
                text = "message $i",
                thread = null,
                replyTo = null,
                data = dataPourMsg,
                sentAt = "2026-12-29T18:00:00Z",
                senderAccount = "organisation-a/passerelle-1",
                signaturePresente = true,
                signatureVerifiee = true,
                receivedAt = "2026-12-29T18:00:01Z",
                organisation = "organisation-a",
                zoneOrigine = "zone-a",
                zoneDestination = "zone-a",
                cheminSauts = 1,
                expireEpochSec = expire.epochSecond,
            )
            boite1.enregistrerMessageEtRejeu(msg, expire, now)
        }
        check(fichier.length() <= 5L * 1024L * 1024L) {
            "fichier boîte non borné en octets : ${fichier.length()}"
        }
        // Relecture après redémarrage dans la même enveloppe -Xmx128m
        val boite2 = BoiteEtAntiRejeu(fichierDisque = fichier)
        check(boite2.avertissementChargement == null) {
            "avertissement inattendu : ${boite2.avertissementChargement}"
        }
        check(boite2.messages().isNotEmpty()) { "boîte vide après relecture" }
        // Tous les 200 messages (même les évincés de la boîte) doivent rester bloqués par l'anti-rejeu !
        val premierRejeu = try {
            boite2.enregistrerMessageEtRejeu(
                BusMessage(
                    id = "msg-60k-0001",
                    from = "agent@serveur-a/1",
                    to = "telephone@mob1/i1",
                    text = "rejeu",
                    thread = null,
                    replyTo = null,
                    data = null,
                    sentAt = "2026-12-29T18:00:00Z",
                    senderAccount = "organisation-a/passerelle-1",
                    receivedAt = "2026-12-29T18:00:01Z",
                    organisation = "organisation-a",
                    zoneOrigine = "zone-a",
                    zoneDestination = "zone-a",
                    expireEpochSec = expire.epochSecond,
                ),
                expire,
                now,
            )
            false
        } catch (e: ErreurFederationProtocole) {
            e.code == "rejeu"
        }
        check(premierRejeu) { "le rejeu du 1er message évincé de la boîte n'a pas été bloqué" }
        println("OK_128M taille=${fichier.length()} gardes=${boite2.messages().size}")
    }
}

class BoiteMemoireEtAntiRejeuSepareA102A103Test {

    @get:Rule
    val tmpDir = TemporaryFolder()

    @Test
    fun a102_200Messages60KioZerosDans128MoReussissentSansOomEtBorneOctets() {
        val fichier = File(tmpDir.root, "boite-a102.json")
        val javaBin = File(System.getProperty("java.home"), "bin/java").absolutePath
        val cp = System.getProperty("java.class.path")
        val proc = ProcessBuilder(
            javaBin,
            "-Xmx128m",
            "-cp",
            cp,
            WorkerBoite128MoA102::class.java.name,
            fichier.absolutePath,
        ).redirectErrorStream(true).start()
        val sortie = proc.inputStream.bufferedReader().readText()
        val code = proc.waitFor()
        assertEquals(
            "A102 : le traitement et la relecture de 200 x 60 Kio de 0,0,0... doivent réussir dans 128 Mo :\n$sortie",
            0,
            code,
        )
        assertTrue("sortie attendue : $sortie", sortie.contains("OK_128M"))
    }

    @Test
    fun a103_boiteAbimeeGardeAntiRejeuSepareEtPerteAntiRejeuMarqueDoublonPossible12Min() {
        val fichierBoite = File(tmpDir.root, "boite-a103.json")
        val now = Instant.parse("2026-12-29T18:00:00Z")
        val expire = now.plusSeconds(600)

        fun msg(id: String) = BusMessage(
            id = id,
            from = "agent@serveur-a/1",
            to = "telephone@mob1/i1",
            text = "salut $id",
            thread = null,
            replyTo = null,
            data = null,
            sentAt = "2026-12-29T18:00:00Z",
            senderAccount = "organisation-a/passerelle-1",
            signaturePresente = true,
            signatureVerifiee = true,
            receivedAt = "2026-12-29T18:00:01Z",
            organisation = "organisation-a",
            zoneOrigine = "zone-a",
            zoneDestination = "zone-a",
            cheminSauts = 1,
            expireEpochSec = expire.epochSecond,
        )

        val boite1 = BoiteEtAntiRejeu(fichierDisque = fichierBoite)
        boite1.enregistrerMessageEtRejeu(msg("msg-a103-1"), expire, now)

        // 1) Corrompre uniquement le fichier boîte : l'anti-rejeu dans son fichier à part DOIT survivre !
        fichierBoite.writeText("{tronque", Charsets.UTF_8)
        val boite2 = BoiteEtAntiRejeu(
            fichierDisque = fichierBoite,
            clock = java.time.Clock.fixed(now.plusSeconds(10), java.time.ZoneOffset.UTC),
        )
        assertFalse(boite2.avertissementChargement.isNullOrBlank())
        val errRejeu = assertThrows(ErreurFederationProtocole::class.java) {
            boite2.enregistrerMessageEtRejeu(msg("msg-a103-1"), expire, now.plusSeconds(10))
        }
        assertEquals("rejeu", errRejeu.code)

        // 2) Corrompre le fichier anti-rejeu séparé -> pendant 12 min, tout message est marqué « doublon possible »
        val fichierRejeu = File(tmpDir.root, "boite-a103.json.rejeu")
        assertTrue("un fichier anti-rejeu à part doit exister", fichierRejeu.isFile)
        fichierRejeu.writeText("\u0000CORROMPU", Charsets.UTF_8)

        val tReprise = now.plusSeconds(20)
        val boite3 = BoiteEtAntiRejeu(
            fichierDisque = fichierBoite,
            clock = java.time.Clock.fixed(tReprise, java.time.ZoneOffset.UTC),
        )
        val mPendant = boite3.enregistrerMessageEtRejeu(msg("msg-a103-2"), expire.plusSeconds(60), tReprise)
        assertTrue("A103 : pendant 12 min après perte anti-rejeu, le message doit être marqué doublonPossible", mPendant.doublonPossible)
        assertTrue(
            "l'étiquette de zone ou signature doit afficher 'doublon possible'",
            mPendant.resumeZone()?.contains("doublon possible", ignoreCase = true) == true &&
                mPendant.etiquetteSignature().contains("doublon possible", ignoreCase = true),
        )

        // Au-delà de 12 minutes (720 s), les nouveaux messages ne portent plus la mention « doublon possible »
        val tApres12Min = tReprise.plusSeconds(721)
        val boite4 = BoiteEtAntiRejeu(
            fichierDisque = fichierBoite,
            clock = java.time.Clock.fixed(tApres12Min, java.time.ZoneOffset.UTC),
        )
        val mApres = boite4.enregistrerMessageEtRejeu(msg("msg-a103-3"), tApres12Min.plusSeconds(600), tApres12Min)
        assertFalse("après 12 min, doublonPossible doit repasser à false", mApres.doublonPossible)
        assertNull(mApres.etiquetteSignature().takeIf { it.contains("doublon possible") })
    }
}
