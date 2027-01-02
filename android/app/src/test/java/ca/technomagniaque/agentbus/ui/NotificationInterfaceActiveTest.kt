package ca.technomagniaque.agentbus.ui

import android.app.Notification
import android.app.NotificationManager
import android.content.ComponentName
import android.content.Intent
import android.content.pm.ActivityInfo
import android.content.pm.ResolveInfo
import androidx.work.testing.WorkManagerTestInitHelper
import ca.technomagniaque.agentbus.assistant.DemandeConfirmationBiometrique
import ca.technomagniaque.agentbus.assistant.NotificationsDemandeOrdre
import ca.technomagniaque.agentbus.mqtt.BusService
import ca.technomagniaque.agentbus.provisionnement.RenouvellementWorker
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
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

/**
 * Les notifications qui ramènent l'utilisateur dans l'application (service MQTT et alerte de
 * renouvellement) doivent ouvrir l'interface principale de la variante installée (EssaiQtActivity
 * dans essaiQt, MainActivity ailleurs). Les demandes d'ordre signé restent sur MainActivity.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35])
class NotificationInterfaceActiveTest {

    @Before
    fun initWorkManager() {
        WorkManagerTestInitHelper.initializeTestWorkManager(RuntimeEnvironment.getApplication())
    }

    private fun enregistrerLanceur(classeActivite: String) {
        val app = RuntimeEnvironment.getApplication()
        val pm = Shadows.shadowOf(app.packageManager)
        val filtre = Intent(Intent.ACTION_MAIN).apply {
            addCategory(Intent.CATEGORY_LAUNCHER)
            setPackage(app.packageName)
        }
        val info = ResolveInfo().apply {
            activityInfo = ActivityInfo().apply {
                packageName = app.packageName
                name = classeActivite
                exported = true
            }
        }
        pm.addResolveInfoForIntent(filtre, info)
    }

    private fun intentionNotificationBus(): Intent {
        val controller = Robolectric.buildService(BusService::class.java).create()
        try {
            val service = controller.get()
            val methode = BusService::class.java.getDeclaredMethod("notification", String::class.java)
            methode.isAccessible = true
            val notif = methode.invoke(service, "connecté") as Notification
            val pi = notif.contentIntent
            assertNotNull("la notification du service doit avoir un contentIntent", pi)
            return Shadows.shadowOf(pi).savedIntent
        } finally {
            controller.destroy()
        }
    }

    @Test
    fun notificationsOuvrentEssaiQtQuandCestLeLanceurDeLaVariante() {
        val app = RuntimeEnvironment.getApplication()
        val classeQt = "ca.technomagniaque.agentbus.ui.qt.EssaiQtActivity"
        enregistrerLanceur(classeQt)

        val intentBus = intentionNotificationBus()
        assertEquals(
            "la notification du service doit ouvrir l'activité lanceur (EssaiQtActivity)",
            ComponentName(app.packageName, classeQt),
            intentBus.component,
        )
        assertEquals(Intent.ACTION_MAIN, intentBus.action)
        assertTrue(intentBus.hasCategory(Intent.CATEGORY_LAUNCHER))
        assertTrue((intentBus.flags and Intent.FLAG_ACTIVITY_NEW_TASK) != 0)

        RenouvellementWorker.notifierAlerte(app, "Certificat", "Renouvellement nécessaire")
        val nm = Shadows.shadowOf(app.getSystemService(NotificationManager::class.java))
        val notifRenouv = nm.allNotifications.lastOrNull()
        assertNotNull("l'alerte de renouvellement doit publier une notification", notifRenouv)
        val intentRenouv = Shadows.shadowOf(notifRenouv!!.contentIntent).savedIntent
        assertEquals(
            "l'alerte de renouvellement doit ouvrir l'activité lanceur (EssaiQtActivity)",
            ComponentName(app.packageName, classeQt),
            intentRenouv.component,
        )
    }

    @Test
    fun notificationsReplientSurMainActivitySiAucunLanceurOuVarianteNative() {
        val app = RuntimeEnvironment.getApplication()
        val intentBus = intentionNotificationBus()
        assertEquals(MainActivity::class.java.name, intentBus.component?.className)

        // Les demandes d'ordre signé restent toujours sur l'interface native (règle § 3.2).
        val classeQt = "ca.technomagniaque.agentbus.ui.qt.EssaiQtActivity"
        enregistrerLanceur(classeQt)
        val intentOrdre = NotificationsDemandeOrdre.construireIntentOrdre(app, "jeton-test")
        val demande = DemandeConfirmationBiometrique(
            destinataire = "claude@serveur-a",
            texteExact = "vérifier les disques",
            zoneOrigine = "zone-a",
            zoneCible = "zone-a",
            estInterZone = false,
            organisationsCible = emptyList(),
            avertissementCriticite = null,
        )
        NotificationsDemandeOrdre.notifierDemandeOrdre(app, intentOrdre, demande)
        val nm = Shadows.shadowOf(app.getSystemService(NotificationManager::class.java))
        val notifOrdre = nm.allNotifications.last()
        val cibleOrdre = Shadows.shadowOf(notifOrdre.contentIntent).savedIntent
        assertEquals(MainActivity::class.java.name, cibleOrdre.component?.className)
    }

    @Test
    fun lanceurExterneOuPackageManagerEnErreurReplieSurMainActivity() {
        val app = RuntimeEnvironment.getApplication()
        val pm = Shadows.shadowOf(app.packageManager)
        val filtre = Intent(Intent.ACTION_MAIN).apply {
            addCategory(Intent.CATEGORY_LAUNCHER)
            setPackage(app.packageName)
        }
        // Simuler une résolution incohérente vers un autre paquet : doit être refusée.
        val infoExterne = ResolveInfo().apply {
            activityInfo = ActivityInfo().apply {
                packageName = "com.autre.paquet"
                name = "com.autre.paquet.AutreActivity"
                exported = true
            }
        }
        pm.addResolveInfoForIntent(filtre, infoExterne)
        val intent = LogiqueInterface.intentionOuvertureApplication(app)
        assertEquals(app.packageName, intent.component?.packageName)
        assertEquals(MainActivity::class.java.name, intent.component?.className)
    }
}
