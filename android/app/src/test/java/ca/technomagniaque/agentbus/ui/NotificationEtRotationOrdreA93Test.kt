package ca.technomagniaque.agentbus.ui

import android.app.NotificationManager
import android.content.Context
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
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.Robolectric
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.Shadows
import org.robolectric.annotation.Config
import java.time.Instant

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35])
class NotificationEtRotationOrdreA93Test {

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

    private fun publierNotification(ctx: Context, intent: Intent, demande: DemandeConfirmationBiometrique) {
        val notifMethod = AgentBusAppFunctionsEntryPoint.Companion::class.java.getDeclaredMethod(
            "notifierDemandeOrdre",
            Context::class.java,
            Intent::class.java,
            DemandeConfirmationBiometrique::class.java,
        ).apply { isAccessible = true }
        notifMethod.invoke(AgentBusAppFunctionsEntryPoint.Companion, ctx, intent, demande)
    }

    private fun texteVue(activity: MainActivity, nomChamp: String): String {
        val field = MainActivity::class.java.getDeclaredField(nomChamp).apply { isAccessible = true }
        val view = field.get(activity)
        return when (view) {
            is EditText -> view.text.toString()
            is TextView -> view.text.toString()
            else -> error("champ inattendu : $nomChamp")
        }
    }

    @Test
    fun a93_notificationOrdreExpireApresDeuxMinutes() {
        val ctx = RuntimeEnvironment.getApplication()
        val zone = preparerZone()
        val demande = DemandeConfirmationBiometrique(
            destinataire = zone.groupe.controleurAdresse,
            texteExact = "redemarrer agent-a",
            zoneOrigine = zone.zoneId,
            zoneCible = zone.zoneId,
            estInterZone = false,
            organisationsCible = listOf(zone.organisationId),
            avertissementCriticite = null,
        )
        val jeton = RegistreDemandesOrdre.enregistrer(demande)
        val intent = AgentBusAppFunctionsEntryPoint.construireIntentOrdre(ctx, jeton)
        publierNotification(ctx, intent, demande)

        val nm = ctx.getSystemService(NotificationManager::class.java)
        val notif = Shadows.shadowOf(nm).allNotifications.single()
        assertEquals(
            "A93 : la notification d'ordre doit expirer automatiquement après 2 minutes",
            RegistreDemandesOrdre.DUREE_VALIDITE.toMillis(),
            notif.timeoutAfter,
        )
    }

    @Test
    fun a93_autreApplicationNePeutPasEffacerNotificationAvecFauxJetonOuSansJeton() {
        val ctx = RuntimeEnvironment.getApplication()
        val zone = preparerZone()
        val demande = DemandeConfirmationBiometrique(
            destinataire = zone.groupe.controleurAdresse,
            texteExact = "arreter passerelle",
            zoneOrigine = zone.zoneId,
            zoneCible = zone.zoneId,
            estInterZone = false,
            organisationsCible = listOf(zone.organisationId),
            avertissementCriticite = null,
        )
        val jetonValide = RegistreDemandesOrdre.enregistrer(demande)
        val intentValide = AgentBusAppFunctionsEntryPoint.construireIntentOrdre(ctx, jetonValide)
        publierNotification(ctx, intentValide, demande)

        val nm = ctx.getSystemService(NotificationManager::class.java)
        assertEquals(1, Shadows.shadowOf(nm).allNotifications.size)

        // 1) Intent externe sans jeton : la notification légitime doit rester affichée.
        val intentSansJeton = Intent(ctx, MainActivity::class.java).apply {
            action = MainActivity.ACTION_PREPARER_ORDRE_BIOMETRIQUE
        }
        val c1 = Robolectric.buildActivity(MainActivity::class.java, intentSansJeton).create()
        assertEquals(
            "A93 : un intent sans jeton ne doit pas supprimer une notification légitime active",
            1,
            Shadows.shadowOf(nm).allNotifications.size,
        )
        c1.destroy()

        // 2) Intent externe avec un jeton inventé : la notification légitime doit rester affichée.
        val intentFauxJeton = AgentBusAppFunctionsEntryPoint.construireIntentOrdre(ctx, "faux-jeton-externe")
        val c2 = Robolectric.buildActivity(MainActivity::class.java, intentFauxJeton).create()
        assertEquals(
            "A93 : un faux jeton ne doit pas supprimer une notification légitime active",
            1,
            Shadows.shadowOf(nm).allNotifications.size,
        )
        c2.destroy()

        // 3) Ouverture avec le vrai jeton : la demande est chargée et la notification est retirée.
        val c3 = Robolectric.buildActivity(MainActivity::class.java, intentValide).create()
        assertEquals(demande.texteExact, texteVue(c3.get(), "orderText"))
        assertEquals(0, Shadows.shadowOf(nm).allNotifications.size)
        c3.destroy()
    }

    @Test
    fun a93_rotationAvantSignatureConserveDemandeEtMessage() {
        val ctx = RuntimeEnvironment.getApplication()
        val zone = preparerZone()
        val demande = DemandeConfirmationBiometrique(
            destinataire = zone.groupe.controleurAdresse,
            texteExact = "recharger configuration relais",
            zoneOrigine = zone.zoneId,
            zoneCible = zone.zoneId,
            estInterZone = false,
            organisationsCible = listOf(zone.organisationId),
            avertissementCriticite = null,
        )
        val jeton = RegistreDemandesOrdre.enregistrer(demande)
        val intent = AgentBusAppFunctionsEntryPoint.construireIntentOrdre(ctx, jeton)

        val c1 = Robolectric.buildActivity(MainActivity::class.java, intent).create().start().resume()
        assertEquals(demande.texteExact, texteVue(c1.get(), "orderText"))
        assertTrue(texteVue(c1.get(), "orderStatus").contains(demande.texteExact))

        val savedState = Bundle()
        c1.saveInstanceState(savedState)
        c1.pause().stop().destroy()

        val c2 = Robolectric.buildActivity(MainActivity::class.java, intent).create(savedState).start().resume()
        assertEquals(
            "A93 : le destinataire doit être conservé après rotation avant signature",
            demande.destinataire,
            texteVue(c2.get(), "orderTo"),
        )
        assertEquals(
            "A93 : le texte de l'ordre doit être conservé après rotation avant signature",
            demande.texteExact,
            texteVue(c2.get(), "orderText"),
        )
        assertTrue(
            "A93 : le statut de relecture doit rester affiché après rotation : '${texteVue(c2.get(), "orderStatus")}'",
            texteVue(c2.get(), "orderStatus").contains(demande.texteExact),
        )
        c2.pause().stop().destroy()
    }
}
