package ca.technomagniaque.agentbus.federation

import ca.technomagniaque.agentbus.bus.CanonicalJson
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.File
import java.time.Instant

class FinBlocageOrdresA108A109Test {

    @get:Rule
    val tmpDir = TemporaryFolder()

    @Test
    fun a108a_ordreBloqueJusquaExpirationPlus120s() {
        val f = File(tmpDir.newFolder("a108a"), "ordres.json")
        val now = Instant.now()
        val expire = now.plusSeconds(300)
        val reg = RegistreOrdresIncertains(f)
        reg.enregistrer("ord-a108-a", expire, now)

        val avantFin = reg.actifs(expire.plusSeconds(119))
        assertEquals("l'ordre doit rester bloqué jusqu'à expiration + 120 s", 1, avantFin.size)
        assertEquals("ord-a108-a", avantFin.first().id)

        val apresFin = reg.actifs(expire.plusSeconds(120))
        assertTrue("l'ordre doit être libéré à expiration + 120 s", apresFin.isEmpty())
    }

    @Test
    fun a108b_registreIllisible_bloque12MinEcritSurDisqueEtPrevientSurDeuxDemarrages() {
        val f = File(tmpDir.newFolder("a108b"), "ordres.json")
        f.writeText("{corrompu", Charsets.UTF_8)

        val avant = Instant.now()
        val reg1 = RegistreOrdresIncertains(f)
        val apres = Instant.now()

        assertTrue(
            "l'alerte doit dire qu'un ordre précédent peut encore arriver : ${reg1.avertissementChargement}",
            reg1.avertissementChargement?.contains("un ordre précédent peut encore arriver", ignoreCase = true) == true,
        )
        assertTrue("le blocage de 12 minutes doit être écrit sur disque", f.isFile)
        val actifs1 = reg1.actifs(avant.plusSeconds(710))
        assertEquals("la signature doit être bloquée pendant 12 minutes", 1, actifs1.size)

        // Second démarrage tant que les 12 minutes ne sont pas écoulées : blocage et alerte persistent.
        val reg2 = RegistreOrdresIncertains(f)
        assertEquals(1, reg2.actifs(avant.plusSeconds(710)).size)
        assertTrue(
            "l'alerte doit persister au second démarrage : ${reg2.avertissementChargement}",
            reg2.avertissementChargement?.contains("un ordre précédent peut encore arriver", ignoreCase = true) == true,
        )
        assertTrue("la fin du blocage ne doit pas dépasser 12 minutes", reg1.actifs(apres.plusSeconds(721)).isEmpty())
        assertTrue(reg2.actifs(apres.plusSeconds(721)).isEmpty())
    }

    @Test
    fun a108c_expirationTropLointaine_rameneeA12Minutes() {
        val f = File(tmpDir.newFolder("a108c"), "ordres.json")
        val now = Instant.now()
        val reg1 = RegistreOrdresIncertains(f)
        reg1.enregistrer("ord-loin", now.plusSeconds(365L * 86_400L), now)

        assertEquals("bloqué juste avant 12 minutes", 1, reg1.actifs(now.plusSeconds(719)).size)
        assertTrue("ramené au maximum de 12 minutes", reg1.actifs(now.plusSeconds(720)).isEmpty())

        // Fichier déjà écrit sur disque avec une expiration à 1 an (ex. horloge avancée puis corrigée).
        val f2 = File(tmpDir.newFolder("a108c-disque"), "ordres.json")
        f2.writeText(
            CanonicalJson.compact(
                linkedMapOf(
                    "v" to 1,
                    "ordres" to listOf(
                        linkedMapOf(
                            "id" to "ord-disque-loin",
                            "expire_epoch_sec" to now.plusSeconds(365L * 86_400L).epochSecond,
                        ),
                    ),
                ),
            ),
            Charsets.UTF_8,
        )
        val reg2 = RegistreOrdresIncertains(f2)
        val tLecture = Instant.now()
        assertEquals(1, reg2.actifs(tLecture.plusSeconds(710)).size)
        assertTrue("l'expiration relue du disque doit être ramenée à 12 minutes", reg2.actifs(tLecture.plusSeconds(722)).isEmpty())
    }

    @Test
    fun a109_retirerAvecOrdreExpirePresent_retireAussiOrdreDemande() {
        val f = File(tmpDir.newFolder("a109"), "ordres.json")
        val now = Instant.now()
        val reg1 = RegistreOrdresIncertains(f)
        reg1.enregistrer("ord-exp", now.plusSeconds(60), now)
        reg1.enregistrer("ord-cible", now.plusSeconds(300), now)

        val plusTard = now.plusSeconds(200)
        reg1.retirer("ord-cible", plusTard)

        val reg2 = RegistreOrdresIncertains(f)
        val restants = reg2.actifs(plusTard)
        assertFalse(
            "l'ordre confirmé retiré en même temps qu'un ordre expiré ne doit plus rester bloqué : $restants",
            restants.any { it.id == "ord-cible" },
        )
    }
}
