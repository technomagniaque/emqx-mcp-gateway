package ca.technomagniaque.agentbus.ui.qt

import android.content.Context
import androidx.work.testing.WorkManagerTestInitHelper
import ca.technomagniaque.agentbus.bus.CanonicalJson
import ca.technomagniaque.agentbus.mqtt.BusState
import ca.technomagniaque.agentbus.ui.LogiqueInterface
import ca.technomagniaque.agentbus.ui.ResultatEnvoiMessage
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.Config
import java.time.Instant
import java.time.ZoneId

/**
 * Essai hostile de bout en bout sur fichier de zone tronqué/corrompu :
 * MaZoneStore -> LogiqueInterface.lireZone -> PresentateurQt -> EtatEcran.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35])
class ZoneTronqueeInterfaceQtTest {

    @Before
    fun initWorkManager() {
        WorkManagerTestInitHelper.initializeTestWorkManager(RuntimeEnvironment.getApplication())
    }

    @Test
    fun fichierZoneTronqueConserveSurDisqueExposeIllisibleSansFuiteEtBloqueNouvelleZone() {
        val app = RuntimeEnvironment.getApplication()
        val prefs = app.getSharedPreferences("agentbus_ma_zone", Context.MODE_PRIVATE)
        val brutTronque = """{"v":1,"zone_id":"zone-a","ca_pem":"-----BEGIN CERTIFICATE-----\nMIIBIjANBgkqh"""
        assertTrue(prefs.edit().putString("ma_zone_json_v1", brutTronque).commit())

        val lecture = LogiqueInterface.lireZone(app)
        assertNull("une zone tronquée ne doit pas être considérée comme valide", lecture.zone)
        assertNotNull("une erreur lisible doit être remontée", lecture.erreur)
        assertEquals(
            "le fichier tronqué doit rester conservé intact sur disque (jamais écrasé)",
            brutTronque,
            prefs.getString("ma_zone_json_v1", null),
        )

        val appels = mutableListOf<String>()
        val pres = PresentateurQt(
            effets = object : EffetsEcran {
                override fun ouvrirScanner() { appels += "scanner" }
                override fun verifierLien(lien: String) { appels += "lien" }
                override fun verifierCode(adresse: String, code: String) { appels += "code" }
                override fun rejoindre() { appels += "rejoindre" }
                override fun envoyer(adresse: String, zoneCible: String?, texte: String) =
                    ResultatEnvoiMessage.Refuse("sans zone")
                override fun ouvrirCleOrdres() { appels += "cle" }
                override fun ouvrirAncienneInterface() { appels += "ancienne" }
            },
            publier = {},
            horloge = { Instant.parse("2026-06-15T20:00:00Z") },
            fuseau = { ZoneId.of("America/Toronto") },
        )
        pres.definirZone(lecture.zone, lecture.erreur)
        pres.definirBus(BusState())

        val json = pres.etat().toJson()
        @Suppress("UNCHECKED_CAST")
        val racine = CanonicalJson.parse(json) as Map<String, Any?>
        @Suppress("UNCHECKED_CAST")
        val blocZone = racine["zone"] as Map<String, Any?>
        assertEquals("illisible", blocZone["statut"])
        assertTrue(blocZone["erreur"].toString().isNotBlank())
        assertFalse("aucun fragment PEM ne doit fuiter dans le JSON Qt", json.contains("MIIBIjANBgkqh"))

        assertFalse(pres.recevoir("""{"v":1,"action":"scanner_qr"}"""))
        assertFalse(pres.recevoir("""{"v":1,"action":"verifier_lien","lien":"https://[2001:db8::1]:8443/join#d=x"}"""))
        assertFalse(pres.recevoir("""{"v":1,"action":"ouvrir_cle_ordres"}"""))
        assertTrue(
            "l'ouverture de l'ancienne interface reste permise pour effacer et recommencer",
            pres.recevoir("""{"v":1,"action":"ouvrir_ancienne_interface"}"""),
        )
        assertEquals(listOf("ancienne"), appels)
    }
}
