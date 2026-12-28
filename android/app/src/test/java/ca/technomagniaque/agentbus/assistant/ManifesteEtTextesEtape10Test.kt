package ca.technomagniaque.agentbus.assistant

import android.content.ComponentName
import android.content.pm.PackageManager
import androidx.test.core.app.ApplicationProvider
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import java.io.File
import javax.xml.parsers.DocumentBuilderFactory

/**
 * Vérifie l'étape 10 :
 * - liste fermée des permissions et des composants exportés dans le manifeste fusionné ;
 * - service AppFunctions coupé sous l'API 36 (désactivé en API 35, activé en API 36+ via values-v36) ;
 * - outils inutiles retirés et égalité stricte de `NOMS_AUTORISES` ;
 * - politique de confidentialité exacte (CAMERA et rôle de l'assistant).
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35])
class ManifesteEtTextesEtape10Test {

    companion object {
        val OUTILS_ATTENDUS = setOf(
            "lister_zones",
            "lire_messages",
            "interroger_agent",
            "preparer_ordre_biometrique",
        )

        val PERMISSIONS_FERMEES_DEBUG = setOf(
            "android.permission.CHANGE_NETWORK_STATE",
            "android.permission.INTERNET",
            "android.permission.ACCESS_NETWORK_STATE",
            "android.permission.FOREGROUND_SERVICE",
            "android.permission.FOREGROUND_SERVICE_REMOTE_MESSAGING",
            "android.permission.POST_NOTIFICATIONS",
            "android.permission.USE_BIOMETRIC",
            "android.permission.RECEIVE_BOOT_COMPLETED",
            "android.permission.CAMERA",
            "android.permission.USE_FINGERPRINT",
            "android.permission.WAKE_LOCK",
            "ca.technomagniaque.agentbus.DYNAMIC_RECEIVER_NOT_EXPORTED_PERMISSION",
        )

        val EXPORTES_FERMES = setOf(
            "ca.technomagniaque.agentbus.ui.MainActivity",
            "ca.technomagniaque.agentbus.mqtt.DemarrageReceiver",
            "ca.technomagniaque.agentbus.assistant.AgentBusAppFunctionsService",
            "androidx.work.impl.background.systemjob.SystemJobService",
            "androidx.work.impl.diagnostics.DiagnosticsReceiver",
            "androidx.profileinstaller.ProfileInstallReceiver",
        )
    }

    @Test
    fun serviceAppFunctionsDesactiveEnApi35EtManifesteFusionneFerme() {
        val ctx = ApplicationProvider.getApplicationContext<android.content.Context>()
        val comp = ComponentName(ctx, "ca.technomagniaque.agentbus.assistant.AgentBusAppFunctionsService")
        val info = ctx.packageManager.getServiceInfo(comp, PackageManager.MATCH_DISABLED_COMPONENTS)
        assertFalse("sous l'API 36 (API 35), AgentBusAppFunctionsService doit être désactivé", info.enabled)

        // Vérifie la bascule v36 dans les ressources + manifeste source/fusionné
        val boolDefaut = File("src/main/res/values/bools.xml").readText(Charsets.UTF_8)
        val boolV36 = File("src/main/res/values-v36/bools.xml").readText(Charsets.UTF_8)
        assertTrue(boolDefaut.contains("appfunctions_service_enabled\">false<"))
        assertTrue(boolV36.contains("appfunctions_service_enabled\">true<"))

        val pkg = ctx.packageManager.getPackageInfo(
            ctx.packageName,
            PackageManager.GET_PERMISSIONS or
                PackageManager.GET_ACTIVITIES or
                PackageManager.GET_SERVICES or
                PackageManager.GET_RECEIVERS or
                PackageManager.GET_PROVIDERS or
                PackageManager.MATCH_DISABLED_COMPONENTS,
        )
        assertEquals(
            "liste fermée des permissions dans le manifeste fusionné",
            PERMISSIONS_FERMEES_DEBUG,
            pkg.requestedPermissions?.toSet().orEmpty(),
        )
        val exportes = buildSet {
            pkg.activities?.filter { it.exported }?.forEach { add(it.name) }
            pkg.services?.filter { it.exported }?.forEach { add(it.name) }
            pkg.receivers?.filter { it.exported }?.forEach { add(it.name) }
            pkg.providers?.filter { it.exported }?.forEach { add(it.name) }
        }
        assertEquals("liste fermée des composants exportés dans le manifeste fusionné", EXPORTES_FERMES, exportes)

        val mergedFile = File("build/intermediates/merged_manifest/debug/processDebugMainManifest/AndroidManifest.xml")
        assertTrue("le manifeste fusionné doit exister après processDebugMainManifest", mergedFile.isFile)
        val doc = DocumentBuilderFactory.newInstance().newDocumentBuilder().parse(mergedFile)
        val permsXml = (0 until doc.getElementsByTagName("uses-permission").length)
            .map { doc.getElementsByTagName("uses-permission").item(it).attributes.getNamedItem("android:name").nodeValue }
            .toSet()
        assertEquals("uses-permission du XML fusionné", PERMISSIONS_FERMEES_DEBUG, permsXml)
    }

    @Test
    fun catalogueOutilsEgalAListeAttendueEtPolitiqueExacte() {
        assertEquals(
            "la liste fermée d'outils doit être exactement égale à l'attendue",
            OUTILS_ATTENDUS,
            CatalogueOutilsFerme.NOMS_AUTORISES,
        )

        val politique = listOf(File("../docs/POLITIQUE-CONFIDENTIALITE.md"), File("docs/POLITIQUE-CONFIDENTIALITE.md"))
            .firstOrNull { it.isFile }
            ?.readText(Charsets.UTF_8)
            ?: error("docs/POLITIQUE-CONFIDENTIALITE.md introuvable depuis ${File(".").absolutePath}")
        assertFalse(
            "la politique ne doit plus nier la permission CAMERA",
            politique.contains("Aucune permission de localisation, de contacts, de microphone ou de caméra n'est demandée"),
        )
        assertFalse(
            "la politique anglaise ne doit plus nier CAMERA",
            politique.contains("No location, contacts, or camera permissions are used"),
        )
        assertTrue("la politique doit mentionner CAMERA", politique.contains("CAMERA"))
        assertTrue("la politique doit mentionner RECEIVE_BOOT_COMPLETED", politique.contains("RECEIVE_BOOT_COMPLETED"))
        assertFalse(
            "A77 : ne pas laisser croire à un réglage applicatif désactivé par défaut sur Android 16",
            politique.contains("si l'utilisateur choisit d'activer") || politique.contains("If enabled by the user"),
        )
        assertTrue(
            "A77 FR : doit préciser que le contenu des messages reçus est transmis à Google via lireMessages",
            politique.contains("contenu des messages reçus") && politique.contains("activé par défaut"),
        )
        assertTrue(
            "A77 EN : must state received message contents are sent to Google via lireMessages",
            politique.contains("contents of received messages") && politique.contains("enabled by default"),
        )
    }
}
