package ca.technomagniaque.agentbus.assistant

import android.app.NotificationManager
import android.content.Context
import androidx.test.core.app.ApplicationProvider
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.Shadows
import org.robolectric.annotation.Config
import java.io.File
import javax.xml.parsers.DocumentBuilderFactory

/**
 * A124 : compatibilité Android 15 (`minSdk 35`) sans erreur `lintRelease` :
 * - l'annulation/notification d'ordre hors AppFunctionService vit dans [NotificationsDemandeOrdre],
 *   sans dépendance `@RequiresApi(36)` ;
 * - `android.hardware.camera` est déclaré facultatif (`required="false"`) dans le manifeste fusionné.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35])
class Android15CompatA124Test {

    @Test
    fun notificationsDemandeOrdreUtilisablesSousApi35EtCameraFacultativeDansManifeste() {
        val ctx = ApplicationProvider.getApplicationContext<Context>()
        val demande = DemandeConfirmationBiometrique(
            destinataire = "ctrl@srv",
            texteExact = "verifier",
            zoneOrigine = "zone-a",
            zoneCible = "zone-a",
            estInterZone = false,
            organisationsCible = emptyList(),
            avertissementCriticite = null,
        )
        val intent = NotificationsDemandeOrdre.construireIntentOrdre(ctx, "jeton-a124")
        NotificationsDemandeOrdre.notifierDemandeOrdre(ctx, intent, demande)

        val nm = Shadows.shadowOf(ctx.getSystemService(NotificationManager::class.java))
        assertFalse("une notification d'ordre doit être créée", nm.allNotifications.isEmpty())

        NotificationsDemandeOrdre.annulerNotificationOrdre(ctx)
        assertTrue("l'annulation doit fonctionner sous API 35", nm.allNotifications.isEmpty())

        val manifest = File("build/intermediates/merged_manifest/release/processReleaseMainManifest/AndroidManifest.xml")
        assertTrue("manifeste fusionné release attendu", manifest.isFile)
        val doc = DocumentBuilderFactory.newInstance().newDocumentBuilder().parse(manifest)
        val features = doc.getElementsByTagName("uses-feature")
        val map = (0 until features.length).associate { i ->
            val attrs = features.item(i).attributes
            attrs.getNamedItem("android:name").nodeValue to attrs.getNamedItem("android:required")?.nodeValue
        }
        assertEquals("false", map["android.hardware.camera"])
        assertEquals("false", map["android.hardware.camera.any"])
    }
}
