package ca.technomagniaque.agentbus.ui

import android.Manifest
import android.content.pm.PackageManager
import android.graphics.SurfaceTexture
import android.hardware.camera2.CameraCharacteristics
import android.hardware.camera2.CameraDevice
import android.hardware.camera2.CameraManager
import android.os.HandlerThread
import android.view.TextureView
import android.view.View
import android.view.ViewGroup
import android.widget.Button
import android.widget.FrameLayout
import android.widget.TextView
import androidx.test.core.app.ApplicationProvider
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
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
import org.robolectric.shadows.ShadowCameraCharacteristics
import org.robolectric.shadows.ShadowCameraManager

/**
 * A126 :
 * - autorisation accordée puis reprise (`onRequestPermissionsResult` + `onResume`) ne doit
 *   ouvrir la caméra qu'une seule fois ;
 * - fermeture/pause pendant l'ouverture, déconnexion ou erreur caméra ne doit jamais faire
 *   planter l'application : l'erreur s'affiche avec un bouton pour réessayer.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35])
class QrScannerCameraA126Test {

    private var ancienUncaughtHandler: Thread.UncaughtExceptionHandler? = null
    @Volatile private var exceptionNonAttrapee: Throwable? = null

    @Before
    fun init() {
        ShadowCameraManager.reset()
        exceptionNonAttrapee = null
        ancienUncaughtHandler = Thread.getDefaultUncaughtExceptionHandler()
        Thread.setDefaultUncaughtExceptionHandler { _, e ->
            exceptionNonAttrapee = e
        }
    }

    @After
    fun tearDown() {
        Thread.setDefaultUncaughtExceptionHandler(ancienUncaughtHandler)
        ShadowCameraManager.reset()
    }

    private fun enregistrerCameraTest(): CameraManager {
        val ctx = RuntimeEnvironment.getApplication()
        val mgr = ctx.getSystemService(CameraManager::class.java)
        val chars = ShadowCameraCharacteristics.newCameraCharacteristics()
        Shadows.shadowOf(chars).set(CameraCharacteristics.LENS_FACING, CameraCharacteristics.LENS_FACING_BACK)
        Shadows.shadowOf(mgr).addCamera("0", chars)
        return mgr
    }

    private fun preparerSurfaceDisponible(preview: TextureView) {
        val field = TextureView::class.java.getDeclaredField("mSurface").apply { isAccessible = true }
        field.set(preview, SurfaceTexture(0))
    }

    @Suppress("UNCHECKED_CAST")
    private fun camerasCreeesDansShadow(): Set<Any> {
        val f = ShadowCameraManager::class.java.getDeclaredField("createdCameras").apply { isAccessible = true }
        return (f.get(null) as Set<Any>).toSet()
    }

    private fun dernierDeviceDansShadow(): CameraDevice? {
        val f = ShadowCameraManager::class.java.getDeclaredField("lastDevice").apply { isAccessible = true }
        return f.get(null) as? CameraDevice
    }

    private fun dernierCallbackDansShadow(): CameraDevice.StateCallback? {
        val f = ShadowCameraManager::class.java.getDeclaredField("lastCallback").apply { isAccessible = true }
        return f.get(null) as? CameraDevice.StateCallback
    }

    private fun attendreBgThread(activity: QrScannerActivity) {
        val f = QrScannerActivity::class.java.getDeclaredField("bgThread").apply { isAccessible = true }
        val t = f.get(activity) as? HandlerThread ?: return
        Shadows.shadowOf(t.looper).idle()
        Shadows.shadowOf(android.os.Looper.getMainLooper()).idle()
    }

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
    fun autorisationAccordeePuisReprise_ouvreCameraUneSeuleFois() {
        enregistrerCameraTest()
        val ctx = ApplicationProvider.getApplicationContext<android.app.Application>()
        val appShadow = Shadows.shadowOf(ctx)
        appShadow.denyPermissions(Manifest.permission.CAMERA)

        val controller = Robolectric.buildActivity(QrScannerActivity::class.java)
        val activity = controller.create().start().resume().get()
        try {
            val root = activity.findViewById<ViewGroup>(android.R.id.content).getChildAt(0) as FrameLayout
            val preview = root.getChildAt(0) as TextureView
            preparerSurfaceDisponible(preview)

            // Simule l'acceptation de la permission par l'utilisateur :
            // onRequestPermissionsResult(GRANTED) puis onResume().
            appShadow.grantPermissions(Manifest.permission.CAMERA)
            activity.onRequestPermissionsResult(
                101,
                arrayOf(Manifest.permission.CAMERA),
                intArrayOf(PackageManager.PERMISSION_GRANTED),
            )
            // Dans le cycle réel Android, l'activité était en pause pendant la boîte de permission puis reprend.
            controller.pause()
            Shadows.shadowOf(android.os.Looper.getMainLooper()).idle()
            // Reprise sans fermer si la permission vient d'être accordée ou reprise normale :
            // testons d'abord l'ordre exact Android : pause -> requestPermissionsResult -> resume.
            ShadowCameraManager.reset()
            enregistrerCameraTest()

            // Nouveau scénario exact : fenêtre en pause pour le dialogue de permission -> GRANT -> onRequestPermissionsResult -> onResume.
            controller.pause()
            activity.onRequestPermissionsResult(
                101,
                arrayOf(Manifest.permission.CAMERA),
                intArrayOf(PackageManager.PERMISSION_GRANTED),
            )
            controller.resume()

            assertEquals(
                "A126 : autorisation accordée suivie de onResume ne doit ouvrir la caméra qu'une seule fois",
                1,
                camerasCreeesDansShadow().size,
            )
            assertEquals("aucune exception non attrapée attendue", null, exceptionNonAttrapee)
        } finally {
            controller.pause().destroy()
        }
    }

    @Test
    fun deconnexionOuFermeturePendantOuverture_nePlantePasEtProposeReessayer() {
        val mgr = enregistrerCameraTest()
        val ctx = ApplicationProvider.getApplicationContext<android.app.Application>()
        Shadows.shadowOf(ctx).grantPermissions(Manifest.permission.CAMERA)

        val controller = Robolectric.buildActivity(QrScannerActivity::class.java)
        val activity = controller.create().start().resume().get()
        try {
            val root = activity.findViewById<ViewGroup>(android.R.id.content).getChildAt(0) as FrameLayout
            val preview = root.getChildAt(0) as TextureView
            val info = root.getChildAt(1) as TextView
            preparerSurfaceDisponible(preview)
            preview.surfaceTextureListener?.onSurfaceTextureAvailable(preview.surfaceTexture!!, 1280, 720)

            val dev = dernierDeviceDansShadow()
            val cb = dernierCallbackDansShadow()
            assertNotNull("caméra en cours d'ouverture attendue", dev)
            assertNotNull("callback caméra attendu", cb)

            // 1) Pause pendant que la caméra s'ouvre, puis onOpened arrive tardivement sur une caméra fermée :
            controller.pause()
            dev!!.close()
            cb!!.onOpened(dev)
            Shadows.shadowOf(android.os.Looper.getMainLooper()).idle()
            assertEquals(
                "A126 : aucune exception ne doit s'échapper si onOpened arrive après pause/fermeture",
                null,
                exceptionNonAttrapee,
            )
            assertFalse("l'activité ne doit pas planter", activity.isFinishing)

            // 2) Reprise, puis déconnexion / erreur avant ou pendant createCaptureRequest -> erreur affichée + bouton Réessayer :
            ShadowCameraManager.reset()
            enregistrerCameraTest()
            controller.resume()
            val dev2 = dernierDeviceDansShadow()
            val cb2 = dernierCallbackDansShadow()
            assertNotNull(dev2)
            assertNotNull(cb2)
            // Simule la caméra déconnectée au moment où onOpened appelle createCaptureRequest :
            dev2!!.close()
            cb2!!.onOpened(dev2)
            attendreBgThread(activity)
            Shadows.shadowOf(android.os.Looper.getMainLooper()).idle()

            assertEquals("A126 : aucune exception ne doit tuer l'application", null, exceptionNonAttrapee)
            assertFalse("A126 : aucune erreur caméra ne doit fermer l'écran", activity.isFinishing)
            assertTrue(
                "A126 : l'écran doit afficher l'erreur caméra : '${info.text}'",
                info.text.toString().contains("appareil photo", ignoreCase = true) ||
                    info.text.toString().contains("déconnect", ignoreCase = true) ||
                    info.text.toString().contains("erreur", ignoreCase = true),
            )
            val btnReessayer = trouverBouton(root, "Réessayer")
            assertNotNull("A126 : un bouton Réessayer doit être présent", btnReessayer)
            assertEquals(View.VISIBLE, btnReessayer!!.visibility)

            // Cliquer sur Réessayer relance une ouverture propre :
            ShadowCameraManager.reset()
            enregistrerCameraTest()
            btnReessayer.performClick()
            assertEquals("A126 : Réessayer doit relancer une ouverture", 1, camerasCreeesDansShadow().size)
        } finally {
            controller.pause().destroy()
        }
    }
}
