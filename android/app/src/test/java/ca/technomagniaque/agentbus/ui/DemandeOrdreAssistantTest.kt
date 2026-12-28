package ca.technomagniaque.agentbus.ui

import android.content.Intent
import android.os.Bundle
import android.widget.EditText
import android.widget.TextView
import androidx.work.testing.WorkManagerTestInitHelper
import ca.technomagniaque.agentbus.assistant.AgentBusAppFunctionsEntryPoint
import ca.technomagniaque.agentbus.assistant.DemandeConfirmationBiometrique
import ca.technomagniaque.agentbus.assistant.RegistreDemandesOrdre
import ca.technomagniaque.agentbus.crypto.CertificateChainValidator
import ca.technomagniaque.agentbus.federation.AccesPasserelle
import ca.technomagniaque.agentbus.federation.MaZone
import ca.technomagniaque.agentbus.federation.MaZoneStore
import ca.technomagniaque.agentbus.federation.NiveauCriticite
import ca.technomagniaque.agentbus.federation.RattachementGroupe
import ca.technomagniaque.agentbus.federation.TypeControleur
import ca.technomagniaque.agentbus.tls.TestPki
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.Robolectric
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.Config
import java.time.Clock
import java.time.Duration
import java.time.Instant
import java.time.ZoneOffset

/**
 * Vérifie sous Robolectric qu'une intention externe d'ordre est ignorée, qu'un jeton interne est
 * consommé une seule fois (pas rejoué après recréation), qu'il expire après 2 minutes, et que la
 * fin d'un ordre de 1000 caractères est visible avant tout appel biométrique.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35])
class DemandeOrdreAssistantTest {

    @Before
    fun init() {
        val ctx = RuntimeEnvironment.getApplication()
        WorkManagerTestInitHelper.initializeTestWorkManager(ctx)
        RegistreDemandesOrdre.viderPourTest()
    }

    @After
    fun tearDown() {
        RegistreDemandesOrdre.viderPourTest()
    }

    private fun preparerZone(): MaZone {
        val ctx = RuntimeEnvironment.getApplication()
        val caApp = TestPki("CA App", "Org A")
        val caHl = TestPki("CA HL", "Org A")
        val zone = MaZone(
            zoneId = "zone-a",
            nomZone = "Zone A",
            organisationId = "organisation-a",
            nomOrganisation = "Org A",
            caPem = CertificateChainValidator.toPem(listOf(caApp.caCert)),
            caSha256 = CertificateChainValidator.sha256Certificat(caApp.caCert),
            identiteMachine = "mob-1",
            serveurInscriptionUrl = "https://join.exemple.org:8443",
            groupe = RattachementGroupe("principal", TypeControleur.PRINCIPAL, "claude@serveur-a"),
            criticite = NiveauCriticite.STANDARD,
            acces = listOf(AccesPasserelle("gw.exemple.org", 8883)),
            inscritLe = Instant.now().toString(),
            confianceJson = TestPki.confianceJsonPourTest("organisation-a", "zone-a", "claude@serveur-a", "standard", caApp.caCert, caHl.caCert),
        )
        MaZoneStore(ctx).enregistrerNouvelleZone(zone)
        return zone
    }

    private fun champTexte(activity: MainActivity, nomChamp: String): String {
        val field = MainActivity::class.java.getDeclaredField(nomChamp).apply { isAccessible = true }
        return when (val v = field.get(activity)) {
            is EditText -> v.text.toString()
            is TextView -> v.text.toString()
            else -> error("champ inattendu : $nomChamp")
        }
    }

    private fun demande(zone: MaZone, texte: String) = DemandeConfirmationBiometrique(
        destinataire = zone.groupe.controleurAdresse,
        texteExact = texte,
        zoneOrigine = zone.zoneId,
        zoneCible = zone.zoneId,
        estInterZone = false,
        organisationsCible = listOf(zone.organisationId),
        avertissementCriticite = null,
    )

    @Test
    fun intentionExterneAvecDestinataireEtTexteEstIgnoree() {
        val zone = preparerZone()
        val intent = Intent(RuntimeEnvironment.getApplication(), MainActivity::class.java).apply {
            action = MainActivity.ACTION_PREPARER_ORDRE_BIOMETRIQUE
            putExtra("ordre_destinataire", zone.groupe.controleurAdresse)
            putExtra("ordre_texte", "texte externe non autorisé")
            putExtra("ordre_zone", zone.zoneId)
        }
        val controller = Robolectric.buildActivity(MainActivity::class.java, intent).create()
        val activity = controller.get()
        assertEquals(
            "une intention externe ne doit jamais remplir le champ d'ordre",
            "",
            champTexte(activity, "orderText"),
        )
        assertFalse(
            "le statut d'ordre ne doit pas afficher le texte venu de l'intention",
            champTexte(activity, "orderStatus").contains("texte externe non autorisé"),
        )
        controller.destroy()
    }

    @Test
    fun jetonValideEstConsommeUneSeuleFoisEtPasRejoueApresRecreation() {
        val zone = preparerZone()
        val jeton = RegistreDemandesOrdre.enregistrer(demande(zone, "Ordre interne unique"))
        val intent = AgentBusAppFunctionsEntryPoint.construireIntentOrdre(RuntimeEnvironment.getApplication(), jeton)

        val c1 = Robolectric.buildActivity(MainActivity::class.java, intent).create()
        val a1 = c1.get()
        assertEquals("Ordre interne unique", champTexte(a1, "orderText"))
        assertTrue(champTexte(a1, "orderStatus").contains("Ordre interne unique"))
        assertNull("le jeton doit être consommé dès l'ouverture", RegistreDemandesOrdre.consommer(jeton))
        c1.destroy()

        // Écran recréé (savedInstanceState != null) avec la même intention : rien ne se remplit.
        val c2 = Robolectric.buildActivity(MainActivity::class.java, intent).create(Bundle())
        assertEquals("", champTexte(c2.get(), "orderText"))
        c2.destroy()
    }

    @Test
    fun jetonExpireApresDeuxMinutesEstRefuse() {
        val t0 = Instant.parse("2026-12-28T06:00:00Z")
        val zone = preparerZone()
        RegistreDemandesOrdre.clock = Clock.fixed(t0, ZoneOffset.UTC)
        val jeton = RegistreDemandesOrdre.enregistrer(demande(zone, "Ordre expiré"))
        RegistreDemandesOrdre.clock = Clock.fixed(t0.plus(Duration.ofSeconds(121)), ZoneOffset.UTC)
        assertNull("un jeton de plus de 2 minutes doit expirer", RegistreDemandesOrdre.consommer(jeton))
    }

    @Test
    fun ordreDe1000CaracteresAfficheFinAvantSignature() {
        val zone = preparerZone()
        val fin = "FIN_CRITIQUE_A_LIRE_AVANT_SIGNATURE"
        val texteLong = "A".repeat(1000 - fin.length) + fin
        assertEquals(1000, texteLong.length)
        val jeton = RegistreDemandesOrdre.enregistrer(demande(zone, texteLong))
        val intent = AgentBusAppFunctionsEntryPoint.construireIntentOrdre(RuntimeEnvironment.getApplication(), jeton)

        val controller = Robolectric.buildActivity(MainActivity::class.java, intent).create()
        val activity = controller.get()
        assertTrue("la fin de l'ordre de 1000 caractères doit être visible", champTexte(activity, "orderStatus").contains(fin))
        assertEquals(texteLong, champTexte(activity, "orderText"))

        // Appui explicite sur le bouton d'envoi d'ordre : ouvre le dialogue affichant le texte complet (pas d'auto-signature).
        val sendOrderMethod = MainActivity::class.java.getDeclaredMethod("onSendOrder").apply { isAccessible = true }
        sendOrderMethod.invoke(activity)
        val dialog = org.robolectric.shadows.ShadowAlertDialog.getLatestAlertDialog()
        assertTrue("un dialogue de relecture complète doit s'ouvrir avant l'empreinte", dialog != null && dialog.isShowing)
        val dialogTexts = mutableListOf<String>()
        fun collectText(v: android.view.View) {
            if (v is TextView) dialogTexts += v.text.toString()
            if (v is android.view.ViewGroup) (0 until v.childCount).forEach { collectText(v.getChildAt(it)) }
        }
        dialog.window?.decorView?.let(::collectText)
        assertTrue("la fin de l'ordre de 1000 caractères doit être visible dans le dialogue de relecture", dialogTexts.any { it.contains(fin) })
        dialog.dismiss()
        controller.destroy()
    }
}
