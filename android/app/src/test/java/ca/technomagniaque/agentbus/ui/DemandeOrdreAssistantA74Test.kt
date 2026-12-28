package ca.technomagniaque.agentbus.ui

import android.app.NotificationManager
import android.content.Context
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
import java.time.Clock
import java.time.Duration
import java.time.Instant
import java.time.ZoneOffset

/**
 * A74 : lorsque l'utilisateur ouvre une demande d'ordre dont le jeton a expiré ou a été
 * perdu après redémarrage du processus, l'application l'informe clairement et retire la
 * notification correspondante.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35])
class DemandeOrdreAssistantA74Test {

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
        return (field.get(activity) as TextView).text.toString()
    }

    @Test
    fun demandeExpireeInformeUtilisateurEtRetireNotification() {
        val ctx = RuntimeEnvironment.getApplication()
        val zone = preparerZone()
        val t0 = Instant.parse("2026-12-28T06:00:00Z")
        RegistreDemandesOrdre.clock = Clock.fixed(t0, ZoneOffset.UTC)

        val demande = DemandeConfirmationBiometrique(
            destinataire = zone.groupe.controleurAdresse,
            texteExact = "redemarrer service",
            zoneOrigine = zone.zoneId,
            zoneCible = zone.zoneId,
            estInterZone = false,
            organisationsCible = listOf(zone.organisationId),
            avertissementCriticite = null,
        )
        val jeton = RegistreDemandesOrdre.enregistrer(demande)
        val intent = AgentBusAppFunctionsEntryPoint.construireIntentOrdre(ctx, jeton)
        val notifMethod = AgentBusAppFunctionsEntryPoint.Companion::class.java.getDeclaredMethod(
            "notifierDemandeOrdre",
            Context::class.java,
            android.content.Intent::class.java,
            DemandeConfirmationBiometrique::class.java,
        ).apply { isAccessible = true }
        notifMethod.invoke(AgentBusAppFunctionsEntryPoint.Companion, ctx, intent, demande)

        val nm = ctx.getSystemService(NotificationManager::class.java)
        assertEquals(1, Shadows.shadowOf(nm).allNotifications.size)

        // Expiration > 2 min
        RegistreDemandesOrdre.clock = Clock.fixed(t0.plus(Duration.ofMinutes(3)), ZoneOffset.UTC)
        val controller = Robolectric.buildActivity(MainActivity::class.java, intent).create()
        val statusText = champTexte(controller.get(), "orderStatus")
        assertTrue(
            "A74 : orderStatus doit prévenir que la demande d'ordre a expiré : '$statusText'",
            statusText.contains("expir", ignoreCase = true),
        )
        assertEquals(
            "A74 : la notification d'ordre doit être retirée après expiration",
            0,
            Shadows.shadowOf(nm).allNotifications.size,
        )
        controller.destroy()
    }

    @Test
    fun processusTueJetonAbsentInformeUtilisateurEtRetireNotification() {
        val ctx = RuntimeEnvironment.getApplication()
        val zone = preparerZone()
        val demande = DemandeConfirmationBiometrique(
            destinataire = zone.groupe.controleurAdresse,
            texteExact = "arreter service",
            zoneOrigine = zone.zoneId,
            zoneCible = zone.zoneId,
            estInterZone = false,
            organisationsCible = listOf(zone.organisationId),
            avertissementCriticite = null,
        )
        val jeton = RegistreDemandesOrdre.enregistrer(demande)
        val intent = AgentBusAppFunctionsEntryPoint.construireIntentOrdre(ctx, jeton)
        val notifMethod = AgentBusAppFunctionsEntryPoint.Companion::class.java.getDeclaredMethod(
            "notifierDemandeOrdre",
            Context::class.java,
            android.content.Intent::class.java,
            DemandeConfirmationBiometrique::class.java,
        ).apply { isAccessible = true }
        notifMethod.invoke(AgentBusAppFunctionsEntryPoint.Companion, ctx, intent, demande)

        // Simule un redémarrage de processus : la notification existe toujours mais le registre mémoire est vide.
        RegistreDemandesOrdre.viderPourTest()
        val nm = ctx.getSystemService(NotificationManager::class.java)
        assertEquals(1, Shadows.shadowOf(nm).allNotifications.size)

        val controller = Robolectric.buildActivity(MainActivity::class.java, intent).create()
        val statusText = champTexte(controller.get(), "orderStatus")
        assertTrue(
            "A74 : orderStatus doit informer que la demande d'ordre n'est plus disponible : '$statusText'",
            statusText.contains("introuvable", ignoreCase = true) ||
                statusText.contains("expir", ignoreCase = true) ||
                statusText.contains("redémarr", ignoreCase = true),
        )
        assertEquals(
            "A74 : la notification d'ordre doit être retirée quand le jeton n'existe plus",
            0,
            Shadows.shadowOf(nm).allNotifications.size,
        )
        controller.destroy()
    }
}
