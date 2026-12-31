package ca.technomagniaque.agentbus.ui

import android.Manifest
import android.graphics.SurfaceTexture
import android.hardware.camera2.CameraCharacteristics
import android.hardware.camera2.CameraDevice
import android.hardware.camera2.CameraManager
import android.os.Handler
import android.os.HandlerThread
import android.os.Looper
import android.view.TextureView
import android.view.ViewGroup
import android.widget.FrameLayout
import androidx.test.core.app.ApplicationProvider
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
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
 * A130 : si l'utilisateur quitte l'écran pendant l'ouverture asynchrone de la caméra (`onPause` /
 * `onDestroy` avant `onOpened`), le thread d'ouverture doit rester vivant le temps de recevoir
 * `onOpened(camera)`, fermer immédiatement `camera`, puis s'arrêter proprement.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35])
class QrScannerFermetureA130Test {

    private var ancienUncaughtHandler: Thread.UncaughtExceptionHandler? = null
    @Volatile private var exceptionNonAttrapee: Throwable? = null

    @Before
    fun init() {
        ShadowCameraManager.reset()
        exceptionNonAttrapee = null
        ancienUncaughtHandler = Thread.getDefaultUncaughtExceptionHandler()
        Thread.setDefaultUncaughtExceptionHandler { _, e -> exceptionNonAttrapee = e }
    }

    @After
    fun tearDown() {
        Thread.setDefaultUncaughtExceptionHandler(ancienUncaughtHandler)
        ShadowCameraManager.reset()
    }

    private fun enregistrerCameraTest() {
        val mgr = RuntimeEnvironment.getApplication().getSystemService(CameraManager::class.java)
        val chars = ShadowCameraCharacteristics.newCameraCharacteristics()
        Shadows.shadowOf(chars).set(CameraCharacteristics.LENS_FACING, CameraCharacteristics.LENS_FACING_BACK)
        Shadows.shadowOf(mgr).addCamera("0", chars)
    }

    private fun preparerSurfaceDisponible(preview: TextureView) {
        val field = TextureView::class.java.getDeclaredField("mSurface").apply { isAccessible = true }
        field.set(preview, SurfaceTexture(0))
    }

    private fun champPrive(activity: QrScannerActivity, nom: String): Any? {
        val f = QrScannerActivity::class.java.getDeclaredField(nom).apply { isAccessible = true }
        return f.get(activity)
    }

    private fun dernierDeviceDansShadow(): CameraDevice? {
        val f = ShadowCameraManager::class.java.getDeclaredField("lastDevice").apply { isAccessible = true }
        return f.get(null) as? CameraDevice
    }

    private fun dernierCallbackDansShadow(): CameraDevice.StateCallback? {
        val f = ShadowCameraManager::class.java.getDeclaredField("lastCallback").apply { isAccessible = true }
        return f.get(null) as? CameraDevice.StateCallback
    }

    @Test
    fun pausePendantOuvertureCamera_recoitOnOpenedTardifFermeCameraEtArreteThread() {
        enregistrerCameraTest()
        val ctx = ApplicationProvider.getApplicationContext<android.app.Application>()
        Shadows.shadowOf(ctx).grantPermissions(Manifest.permission.CAMERA)

        val controller = Robolectric.buildActivity(QrScannerActivity::class.java)
        val activity = controller.create().start().resume().get()
        try {
            val root = activity.findViewById<ViewGroup>(android.R.id.content).getChildAt(0) as FrameLayout
            val preview = root.getChildAt(0) as TextureView
            val threadOuverture = champPrive(activity, "bgThread") as? HandlerThread
            val handlerOuverture = champPrive(activity, "bgHandler") as? Handler
            assertNotNull("HandlerThread d'ouverture attendu", threadOuverture)
            assertNotNull("Handler d'ouverture attendu", handlerOuverture)

            // Retient le HandlerThread pour simuler la latence réelle d'ouverture caméra avant onOpened :
            val blocageOuverture = java.util.concurrent.CountDownLatch(1)
            assertTrue(handlerOuverture!!.post { blocageOuverture.await(5, java.util.concurrent.TimeUnit.SECONDS) })

            preparerSurfaceDisponible(preview)
            preview.surfaceTextureListener?.onSurfaceTextureAvailable(preview.surfaceTexture!!, 1280, 720)

            val dev = dernierDeviceDansShadow()
            val cb = dernierCallbackDansShadow()
            assertNotNull("caméra en cours d'ouverture attendue", dev)
            assertNotNull("callback openCamera attendu", cb)
            assertEquals("ouverture caméra doit être en cours avant onPause", true, champPrive(activity, "cameraOuvertureEnCours"))

            // L'utilisateur quitte l'écran avant que le système n'ait livré onOpened :
            controller.pause()

            // Tant que onOpened n'a pas encore été livré, le Handler d'ouverture doit accepter
            // le rappel tardif du système afin de pouvoir fermer la caméra :
            val poste = handlerOuverture.post { cb!!.onOpened(dev!!) }
            blocageOuverture.countDown()
            assertTrue(
                "A130 : le Handler passé à openCamera ne doit pas être arrêté avant que onOpened ferme la caméra",
                poste,
            )
            threadOuverture!!.join(1000)
            Shadows.shadowOf(Looper.getMainLooper()).idle()

            // La caméra doit maintenant être fermée (toute opération dessus échoue avec IllegalStateException) :
            assertThrows(IllegalStateException::class.java) {
                dev!!.createCaptureRequest(CameraDevice.TEMPLATE_PREVIEW)
            }
            assertFalse("A130 : le thread d'ouverture doit s'arrêter après avoir fermé la caméra", threadOuverture.isAlive)
            assertNull("aucune exception non attrapée attendue", exceptionNonAttrapee)
        } finally {
            controller.destroy()
        }
    }
}
