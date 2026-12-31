package ca.technomagniaque.agentbus.ui

import android.Manifest
import android.graphics.Rect
import android.graphics.SurfaceTexture
import android.hardware.camera2.CameraCharacteristics
import android.hardware.camera2.CameraManager
import android.os.Looper
import android.util.Range
import android.view.MotionEvent
import android.view.TextureView
import android.view.View
import android.view.ViewGroup
import android.widget.Button
import android.widget.FrameLayout
import android.widget.TextView
import androidx.test.core.app.ApplicationProvider
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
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
import java.io.File
import java.nio.ByteBuffer
import java.util.concurrent.TimeUnit

/**
 * A127 + variante essai + suppression du décodeur Java cassé :
 * - zxing-cpp (`LecteurQrNatif`) et extraction plan Y sans secours Java ZXing trompeur ;
 * - sélection 1920x1080, cadre de visée, lampe, zoom, netteté au toucher, délais 4 s / 10 s ;
 * - refus d'un QR non-invitation sans fermer l'écran ;
 * - variante `essai` et flash facultatif déclarés.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35])
class QrScannerA127Test {

    @Before
    fun init() {
        ShadowCameraManager.reset()
    }

    @After
    fun tearDown() {
        ShadowCameraManager.reset()
    }

    private fun enregistrerCameraComplete(avecFlash: Boolean = true) {
        val mgr = RuntimeEnvironment.getApplication().getSystemService(CameraManager::class.java)
        val chars = ShadowCameraCharacteristics.newCameraCharacteristics()
        val sc = Shadows.shadowOf(chars)
        sc.set(CameraCharacteristics.LENS_FACING, CameraCharacteristics.LENS_FACING_BACK)
        sc.set(CameraCharacteristics.SENSOR_ORIENTATION, 90)
        sc.set(CameraCharacteristics.FLASH_INFO_AVAILABLE, avecFlash)
        sc.set(CameraCharacteristics.CONTROL_ZOOM_RATIO_RANGE, Range(1.0f, 4.0f))
        sc.set(
            CameraCharacteristics.CONTROL_AF_AVAILABLE_MODES,
            intArrayOf(
                CameraCharacteristics.CONTROL_AF_MODE_CONTINUOUS_PICTURE,
                CameraCharacteristics.CONTROL_AF_MODE_AUTO,
            ),
        )
        sc.set(CameraCharacteristics.CONTROL_MAX_REGIONS_AF, 1)
        sc.set(CameraCharacteristics.SENSOR_INFO_ACTIVE_ARRAY_SIZE, Rect(0, 0, 4000, 3000))
        Shadows.shadowOf(mgr).addCamera("0", chars)
    }

    private fun trouverVueParType(root: View, cls: Class<*>): View? {
        if (cls.isInstance(root)) return root
        if (root is ViewGroup) {
            for (i in 0 until root.childCount) {
                trouverVueParType(root.getChildAt(i), cls)?.let { return it }
            }
        }
        return null
    }

    private fun trouverBouton(root: View, prefixe: String): Button? {
        if (root is Button && root.text.toString().startsWith(prefixe)) return root
        if (root is ViewGroup) {
            for (i in 0 until root.childCount) {
                trouverBouton(root.getChildAt(i), prefixe)?.let { return it }
            }
        }
        return null
    }

    @Test
    fun lecteurNatifSansSecoursJavaEtExtractionPlanYAvecRemplissage() {
        // Sur JVM sans libzxingcpp_android.so, aucun secours Java ne doit être exécuté silencieusement :
        val lecteurJvm = LecteurQrNatif()
        assertFalse("libzxingcpp_android.so absent sur JVM : pas de faux secours Java", lecteurJvm.estDisponible)
        assertNull(lecteurJvm.lire(ByteArray(16), 4, 4))

        // Extraction plan Y avec rowStride > width :
        val buf = ByteBuffer.wrap(
            byteArrayOf(
                1, 2, 3, 99,
                4, 5, 6, 88,
            ),
        )
        val plan = LecteurQrNatif.extrairePlanY(buf, width = 3, height = 2, rowStride = 4)
        assertArrayEquals(byteArrayOf(1, 2, 3, 4, 5, 6), plan)
    }

    @Test
    fun cadreZoomLampeEtMessagesDelaiSansImageNiLecture() {
        enregistrerCameraComplete(avecFlash = true)
        val ctx = ApplicationProvider.getApplicationContext<android.app.Application>()
        Shadows.shadowOf(ctx).grantPermissions(Manifest.permission.CAMERA)

        val controller = Robolectric.buildActivity(QrScannerActivity::class.java)
        val activity = controller.create().start().resume().get()
        try {
            val root = activity.findViewById<ViewGroup>(android.R.id.content).getChildAt(0) as FrameLayout
            val preview = root.getChildAt(0) as TextureView
            val info = root.getChildAt(1) as TextView

            assertNotNull("A127 : CadreViseeView attendu dans l'écran", trouverVueParType(root, CadreViseeView::class.java))
            val champSurface = TextureView::class.java.getDeclaredField("mSurface").apply { isAccessible = true }
            champSurface.set(preview, SurfaceTexture(0))
            preview.layout(0, 0, 1080, 2400)
            preview.surfaceTextureListener?.onSurfaceTextureAvailable(preview.surfaceTexture!!, 1080, 2400)

            val boutonLampe = trouverBouton(root, "Lampe")
            val boutonZoom = trouverBouton(root, "Zoom")
            assertNotNull("A127 : bouton Lampe attendu", boutonLampe)
            assertNotNull("A127 : bouton Zoom attendu", boutonZoom)
            assertEquals(View.VISIBLE, boutonLampe!!.visibility)
            assertEquals("Zoom ×1", boutonZoom!!.text.toString())

            boutonZoom.performClick()
            assertEquals("Zoom ×2", boutonZoom.text.toString())
            boutonZoom.performClick()
            assertEquals("Zoom ×3", boutonZoom.text.toString())
            boutonZoom.performClick()
            assertEquals("Zoom ×1", boutonZoom.text.toString())

            // Toucher simple déclenche la netteté sans crash :
            val down = MotionEvent.obtain(0L, 10L, MotionEvent.ACTION_DOWN, 540f, 1200f, 0)
            val up = MotionEvent.obtain(0L, 20L, MotionEvent.ACTION_UP, 540f, 1200f, 0)
            preview.dispatchTouchEvent(down)
            preview.dispatchTouchEvent(up)
            down.recycle()
            up.recycle()

            // Après 4 s sans image -> message explicite :
            Shadows.shadowOf(Looper.getMainLooper()).idleFor(4100, TimeUnit.MILLISECONDS)
            assertTrue(
                "A127 : message « aucune image » attendu après 4 s, lu : '${info.text}'",
                info.text.toString().contains("aucune image", ignoreCase = true),
            )

            // QR hors-sujet : refuse sans fermer l'écran et affiche un message clair :
            val champGen = QrScannerActivity::class.java.getDeclaredField("sessionGeneration").apply { isAccessible = true }
            val gen = champGen.getLong(activity)
            activity.traiterCodeLu(gen, "https://exemple.invalid/pas-une-invitation")
            Shadows.shadowOf(Looper.getMainLooper()).idle()
            assertFalse("un QR invalide ne doit pas fermer l'écran", activity.isFinishing)
            assertEquals("Ce code QR n'est pas une invitation.", info.text.toString())
        } finally {
            controller.pause().destroy()
        }
    }

    @Test
    fun boutonLampeCacheSansFlash() {
        enregistrerCameraComplete(avecFlash = false)
        val ctx = ApplicationProvider.getApplicationContext<android.app.Application>()
        Shadows.shadowOf(ctx).grantPermissions(Manifest.permission.CAMERA)

        val controller = Robolectric.buildActivity(QrScannerActivity::class.java)
        val activity = controller.create().start().resume().get()
        try {
            val root = activity.findViewById<ViewGroup>(android.R.id.content).getChildAt(0) as FrameLayout
            val preview = root.getChildAt(0) as TextureView
            val champSurface = TextureView::class.java.getDeclaredField("mSurface").apply { isAccessible = true }
            champSurface.set(preview, SurfaceTexture(0))
            preview.surfaceTextureListener?.onSurfaceTextureAvailable(preview.surfaceTexture!!, 1080, 2400)

            val boutonLampe = trouverBouton(root, "Lampe")!!
            assertEquals(View.GONE, boutonLampe.visibility)
        } finally {
            controller.pause().destroy()
        }
    }

    @Test
    fun configurationVarianteEssaiDependanceZxingCppEtFlashFacultatif() {
        val gradle = File("build.gradle.kts").readText()
        assertTrue("zxing-cpp 3.1.1 doit être déclaré", gradle.contains("io.github.zxing-cpp:android:3.1.1@aar"))
        assertFalse("com.google.zxing:core ne doit plus rester dans build.gradle.kts", gradle.contains("com.google.zxing:core"))
        assertTrue("la variante essai doit être configurée", gradle.contains("create(\"essai\")") && gradle.contains(".essai"))
        assertTrue(
            "strings.xml de la variante essai attendu",
            File("src/essai/res/values/strings.xml").readText().contains("AgentBus essai"),
        )
        val manifest = File("src/main/AndroidManifest.xml").readText()
        assertTrue(
            "flash facultatif doit être déclaré dans le manifeste",
            manifest.contains("android.hardware.camera.flash") && manifest.contains("android:required=\"false\""),
        )
        assertTrue(
            "QrScannerActivity doit fixer screenOrientation=\"portrait\"",
            manifest.contains("android:screenOrientation=\"portrait\""),
        )
    }
}
