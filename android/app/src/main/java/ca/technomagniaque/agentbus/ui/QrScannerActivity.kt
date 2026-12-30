package ca.technomagniaque.agentbus.ui

import android.Manifest
import android.annotation.SuppressLint
import android.app.Activity
import android.content.Intent
import android.content.pm.PackageManager
import android.graphics.ImageFormat
import android.graphics.SurfaceTexture
import android.hardware.camera2.CameraCaptureSession
import android.hardware.camera2.CameraCharacteristics
import android.hardware.camera2.CameraDevice
import android.hardware.camera2.CameraManager
import android.hardware.camera2.CaptureRequest
import android.media.ImageReader
import android.os.Bundle
import android.os.Handler
import android.os.HandlerThread
import android.view.Gravity
import android.view.Surface
import android.view.TextureView
import android.view.ViewGroup.LayoutParams.MATCH_PARENT
import android.view.ViewGroup.LayoutParams.WRAP_CONTENT
import android.widget.Button
import android.widget.FrameLayout
import android.widget.TextView
import android.widget.Toast
import androidx.appcompat.app.AppCompatActivity
import androidx.core.content.ContextCompat
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Lecteur de QR code **dans l'application** via Camera2 + ZXing ([QrDecoder]),
 * afin de lire directement `https://<site>/join#d=…` sans lien profond ni navigateur.
 */
class QrScannerActivity : AppCompatActivity() {

    companion object {
        const val EXTRA_QR_TEXTE = "qr_texte"
        private const val REQ_CAMERA = 101
    }

    private lateinit var preview: TextureView
    private var bgThread: HandlerThread? = null
    private var bgHandler: Handler? = null
    private var cameraDevice: CameraDevice? = null
    private var captureSession: CameraCaptureSession? = null
    private var imageReader: ImageReader? = null
    private val dejaTrouve = AtomicBoolean(false)

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val root = FrameLayout(this)
        preview = TextureView(this)
        val info = TextView(this).apply {
            text = "Cadrez le code QR d'invitation dans l'écran"
            textSize = 15f
            setPadding(32, 48, 32, 32)
        }
        val baseMargeBasse = 48
        val annuler = Button(this).apply {
            text = "Annuler"
            setOnClickListener { finish() }
        }
        root.addView(preview, FrameLayout.LayoutParams(MATCH_PARENT, MATCH_PARENT))
        root.addView(
            info,
            FrameLayout.LayoutParams(MATCH_PARENT, WRAP_CONTENT, Gravity.TOP),
        )
        root.addView(
            annuler,
            FrameLayout.LayoutParams(WRAP_CONTENT, WRAP_CONTENT, Gravity.BOTTOM or Gravity.CENTER_HORIZONTAL).apply {
                bottomMargin = baseMargeBasse
            },
        )
        setContentView(root)
        MargesEcran.appliquerSurOverlayCamera(
            activity = this,
            root = root,
            info = info,
            annuler = annuler,
            infoPadGauche = 32,
            infoPadHaut = 48,
            infoPadDroite = 32,
            infoPadBas = 32,
            annulerMargeBasse = baseMargeBasse,
        )
    }

    override fun onResume() {
        super.onResume()
        bgThread = HandlerThread("agentbus-qr-cam").also { it.start(); bgHandler = Handler(it.looper) }
        if (ContextCompat.checkSelfPermission(this, Manifest.permission.CAMERA) != PackageManager.PERMISSION_GRANTED) {
            requestPermissions(arrayOf(Manifest.permission.CAMERA), REQ_CAMERA)
            return
        }
        demarrerOuAttendreSurface()
    }

    override fun onPause() {
        fermerCamera()
        bgThread?.quitSafely()
        bgThread = null
        bgHandler = null
        super.onPause()
    }

    override fun onRequestPermissionsResult(requestCode: Int, permissions: Array<out String>, grantResults: IntArray) {
        super.onRequestPermissionsResult(requestCode, permissions, grantResults)
        if (requestCode == REQ_CAMERA) {
            if (grantResults.firstOrNull() == PackageManager.PERMISSION_GRANTED) {
                demarrerOuAttendreSurface()
            } else {
                Toast.makeText(this, "Autorisation appareil photo refusée", Toast.LENGTH_LONG).show()
                finish()
            }
        }
    }

    private fun demarrerOuAttendreSurface() {
        if (preview.isAvailable) {
            ouvrirCamera()
        } else {
            preview.surfaceTextureListener = object : TextureView.SurfaceTextureListener {
                override fun onSurfaceTextureAvailable(st: SurfaceTexture, w: Int, h: Int) = ouvrirCamera()
                override fun onSurfaceTextureSizeChanged(st: SurfaceTexture, w: Int, h: Int) = Unit
                override fun onSurfaceTextureDestroyed(st: SurfaceTexture): Boolean = true
                override fun onSurfaceTextureUpdated(st: SurfaceTexture) = Unit
            }
        }
    }

    @SuppressLint("MissingPermission")
    private fun ouvrirCamera() {
        val mgr = getSystemService(CameraManager::class.java) ?: return finish()
        val camId = mgr.cameraIdList.firstOrNull { id ->
            mgr.getCameraCharacteristics(id).get(CameraCharacteristics.LENS_FACING) == CameraCharacteristics.LENS_FACING_BACK
        } ?: mgr.cameraIdList.firstOrNull() ?: run {
            Toast.makeText(this, "Aucun appareil photo disponible", Toast.LENGTH_LONG).show()
            return finish()
        }
        val w = 1280
        val h = 720
        val reader = ImageReader.newInstance(w, h, ImageFormat.YUV_420_888, 2).apply {
            setOnImageAvailableListener({ r ->
                val img = r.acquireLatestImage() ?: return@setOnImageAvailableListener
                try {
                    if (!dejaTrouve.get()) {
                        val plane = img.planes[0]
                        val yBytes = QrDecoder.extrairePlanY(plane.buffer, img.width, img.height, plane.rowStride)
                        val texte = QrDecoder.decodePlanY(yBytes, img.width, img.height)
                        if (texte != null && dejaTrouve.compareAndSet(false, true)) {
                            runOnUiThread {
                                setResult(Activity.RESULT_OK, Intent().putExtra(EXTRA_QR_TEXTE, texte))
                                finish()
                            }
                        }
                    }
                } finally {
                    img.close()
                }
            }, bgHandler)
        }
        imageReader = reader
        mgr.openCamera(camId, object : CameraDevice.StateCallback() {
            override fun onOpened(camera: CameraDevice) {
                cameraDevice = camera
                val st = preview.surfaceTexture ?: return
                st.setDefaultBufferSize(w, h)
                val previewSurface = Surface(st)
                val readerSurface = reader.surface
                val req = camera.createCaptureRequest(CameraDevice.TEMPLATE_PREVIEW).apply {
                    addTarget(previewSurface)
                    addTarget(readerSurface)
                    set(CaptureRequest.CONTROL_AF_MODE, CaptureRequest.CONTROL_AF_MODE_CONTINUOUS_PICTURE)
                }
                @Suppress("DEPRECATION")
                camera.createCaptureSession(
                    listOf(previewSurface, readerSurface),
                    object : CameraCaptureSession.StateCallback() {
                        override fun onConfigured(session: CameraCaptureSession) {
                            captureSession = session
                            runCatching { session.setRepeatingRequest(req.build(), null, bgHandler) }
                        }
                        override fun onConfigureFailed(session: CameraCaptureSession) = Unit
                    },
                    bgHandler,
                )
            }
            override fun onDisconnected(camera: CameraDevice) { camera.close() }
            override fun onError(camera: CameraDevice, error: Int) { camera.close() }
        }, bgHandler)
    }

    private fun fermerCamera() {
        runCatching { captureSession?.close() }; captureSession = null
        runCatching { cameraDevice?.close() }; cameraDevice = null
        runCatching { imageReader?.close() }; imageReader = null
    }
}
