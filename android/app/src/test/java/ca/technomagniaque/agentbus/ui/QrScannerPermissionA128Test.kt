package ca.technomagniaque.agentbus.ui

import android.Manifest
import android.content.pm.PackageManager
import android.provider.Settings
import android.view.View
import android.view.ViewGroup
import android.widget.Button
import android.widget.FrameLayout
import android.widget.TextView
import androidx.test.core.app.ApplicationProvider
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNotSame
import org.junit.Assert.assertSame
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.Robolectric
import org.robolectric.RobolectricTestRunner
import org.robolectric.Shadows
import org.robolectric.annotation.Config

/**
 * A128 : après un refus d'autorisation caméra, `onResume` ne doit plus redemander tout seul
 * en boucle ; l'écran affiche un message, « Réessayer » (qui redemande une fois),
 * « Ouvrir les réglages » si Android n'affiche plus la fenêtre, et « Annuler » fonctionne toujours.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35])
class QrScannerPermissionA128Test {

    private fun trouverBouton(root: View, texte: String): Button? {
        if (root is Button && root.text.toString().contains(texte, ignoreCase = true)) return root
        if (root is ViewGroup) {
            for (i in 0 until root.childCount) {
                trouverBouton(root.getChildAt(i), texte)?.let { return it }
            }
        }
        return null
    }

    @Test
    fun refusCameraPuisOnResumeTroisFois_uneSeuleDemandePuisReessayerEnFaitUneDeuxieme() {
        val ctx = ApplicationProvider.getApplicationContext<android.app.Application>()
        Shadows.shadowOf(ctx).denyPermissions(Manifest.permission.CAMERA)

        val controller = Robolectric.buildActivity(QrScannerActivity::class.java)
        val activity = controller.create().start().resume().get()
        val shadowAct = Shadows.shadowOf(activity)
        try {
            val premiereDemande = shadowAct.lastRequestedPermission
            assertNotNull("une demande initiale de permission est attendue", premiereDemande)

            // L'utilisateur refuse la caméra -> Android appelle onRequestPermissionsResult(DENIED) puis onResume().
            activity.onRequestPermissionsResult(
                101,
                arrayOf(Manifest.permission.CAMERA),
                intArrayOf(PackageManager.PERMISSION_DENIED),
            )
            // Trois reprises successives : aucune nouvelle demande automatique ne doit partir.
            repeat(3) {
                controller.pause().resume()
                assertSame(
                    "A128 : après refus, onResume ne doit pas redemander la permission (boucle n°${it + 1})",
                    premiereDemande,
                    shadowAct.lastRequestedPermission,
                )
            }

            val root = activity.findViewById<ViewGroup>(android.R.id.content).getChildAt(0) as FrameLayout
            val info = root.getChildAt(1) as TextView
            assertTrue(
                "A128 : l'écran doit afficher le refus : '${info.text}'",
                info.text.toString().contains("refus", ignoreCase = true) ||
                    info.text.toString().contains("bloqu", ignoreCase = true) ||
                    info.text.toString().contains("réglages", ignoreCase = true),
            )

            // Bouton Réessayer visible et redemande une 2e fois.
            val btnReessayer = trouverBouton(root, "Réessayer")
            assertNotNull("bouton Réessayer attendu", btnReessayer)
            assertEquals(View.VISIBLE, btnReessayer!!.visibility)
            btnReessayer.performClick()

            val deuxiemeDemande = shadowAct.lastRequestedPermission
            assertNotSame(
                "A128 : Réessayer doit déclencher une deuxième demande explicite",
                premiereDemande,
                deuxiemeDemande,
            )

            // Si Android n'affiche plus la fenêtre (shouldShowRequestPermissionRationale == false),
            // le bouton « Ouvrir les réglages » est visible et ouvre les paramètres de l'application.
            activity.onRequestPermissionsResult(
                101,
                arrayOf(Manifest.permission.CAMERA),
                intArrayOf(PackageManager.PERMISSION_DENIED),
            )
            val btnReglages = trouverBouton(root, "Ouvrir les réglages")
            assertNotNull("A128 : bouton « Ouvrir les réglages » attendu", btnReglages)
            assertEquals(View.VISIBLE, btnReglages!!.visibility)
            btnReglages.performClick()

            val intentReglages = shadowAct.peekNextStartedActivity()
            assertNotNull("A128 : Ouvrir les réglages doit lancer l'écran système", intentReglages)
            assertEquals(Settings.ACTION_APPLICATION_DETAILS_SETTINGS, intentReglages.action)
            assertEquals("package:${ctx.packageName}", intentReglages.dataString)

            // Annuler ferme toujours l'écran.
            val btnAnnuler = trouverBouton(root, "Annuler")!!
            assertFalse(activity.isFinishing)
            btnAnnuler.performClick()
            assertTrue("A128 : Annuler doit fermer l'écran", activity.isFinishing)
        } finally {
            controller.pause().destroy()
        }
    }
}
