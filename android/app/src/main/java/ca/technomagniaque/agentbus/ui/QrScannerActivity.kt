package ca.technomagniaque.agentbus.ui

import android.Manifest
import android.annotation.SuppressLint
import android.app.Activity
import android.content.Intent
import android.content.pm.PackageManager
import android.graphics.Color
import android.graphics.ImageFormat
import android.graphics.SurfaceTexture
import android.hardware.camera2.CameraCaptureSession
import android.hardware.camera2.CameraCharacteristics
import android.hardware.camera2.CameraDevice
import android.hardware.camera2.CameraManager
import android.hardware.camera2.CaptureRequest
import android.media.ImageReader
import android.net.Uri
import android.os.Bundle
import android.os.Handler
import android.os.HandlerThread
import android.provider.Settings
import android.view.Gravity
import android.view.Surface
import android.view.TextureView
import android.view.View
import android.view.ViewGroup.LayoutParams.MATCH_PARENT
import android.view.ViewGroup.LayoutParams.WRAP_CONTENT
import android.widget.Button
import android.widget.FrameLayout
import android.widget.LinearLayout
import android.widget.TextView
import androidx.appcompat.app.AppCompatActivity
import androidx.core.content.ContextCompat
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Lecteur de QR code **dans l'application** via Camera2 + ZXing ([QrDecoder]),
 * afin de lire directement `https://<site>/join#d=…` sans lien profond ni navigateur.
 *
 * Garantit une seule ouverture de caméra à la fois quel que soit l'ordre des rappels Android
 * (`onResume`, `onRequestPermissionsResult`, `onSurfaceTextureAvailable`, `onPause`) et affiche
 * toute erreur caméra avec un bouton « Réessayer » sans jamais fermer l'application (A126).
 */
class QrScannerActivity : AppCompatActivity() {

    companion object {
        const val EXTRA_QR_TEXTE = "qr_texte"
        private const val REQ_CAMERA = 101
        private const val DELAI_FERMETURE_CAMERA_EN_VOL_MS = 2_000L
        private const val TEXTE_ACCUEIL = "Cadrez le code QR d'invitation dans l'écran"
    }

    private lateinit var preview: TextureView
    private lateinit var info: TextView
    private lateinit var reessayer: Button
    private lateinit var ouvrirReglages: Button
    private var bgThread: HandlerThread? = null
    private var bgHandler: Handler? = null
    @Volatile private var cameraDevice: CameraDevice? = null
    @Volatile private var captureSession: CameraCaptureSession? = null
    @Volatile private var imageReader: ImageReader? = null
    @Volatile private var enResume = false
    @Volatile private var demandePermissionEnCours = false
    @Volatile private var permissionRefusee = false
    @Volatile private var cameraOuvertureEnCours = false
    @Volatile private var sessionGeneration = 0L
    private val dejaTrouve = AtomicBoolean(false)
    private val threadsFermetureEnAttente = java.util.Collections.synchronizedSet(mutableSetOf<HandlerThread>())

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val root = FrameLayout(this)
        preview = TextureView(this).apply {
            surfaceTextureListener = object : TextureView.SurfaceTextureListener {
                override fun onSurfaceTextureAvailable(st: SurfaceTexture, w: Int, h: Int) = demarrerSiPret()
                override fun onSurfaceTextureSizeChanged(st: SurfaceTexture, w: Int, h: Int) = Unit
                override fun onSurfaceTextureDestroyed(st: SurfaceTexture): Boolean {
                    fermerCamera()
                    return true
                }
                override fun onSurfaceTextureUpdated(st: SurfaceTexture) = Unit
            }
        }
        info = TextView(this).apply {
            text = TEXTE_ACCUEIL
            textSize = 15f
            setTextColor(Color.WHITE)
            setBackgroundColor(0x99000000.toInt())
            setPadding(32, 48, 32, 32)
        }
        val baseMargeBasse = 48
        val annuler = Button(this).apply {
            text = "Annuler"
            setOnClickListener { finish() }
        }
        reessayer = Button(this).apply {
            text = "Réessayer"
            visibility = View.GONE
            setOnClickListener { relancerApresErreur() }
        }
        ouvrirReglages = Button(this).apply {
            text = "Ouvrir les réglages"
            visibility = View.GONE
            setOnClickListener {
                runCatching {
                    startActivity(
                        Intent(
                            Settings.ACTION_APPLICATION_DETAILS_SETTINGS,
                            Uri.fromParts("package", packageName, null),
                        ),
                    )
                }
            }
        }
        val zoneActionsErreur = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            gravity = Gravity.CENTER_HORIZONTAL
            addView(reessayer, LinearLayout.LayoutParams(WRAP_CONTENT, WRAP_CONTENT))
            addView(ouvrirReglages, LinearLayout.LayoutParams(WRAP_CONTENT, WRAP_CONTENT))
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
        root.addView(
            zoneActionsErreur,
            FrameLayout.LayoutParams(WRAP_CONTENT, WRAP_CONTENT, Gravity.CENTER),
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
        enResume = true
        if (bgThread == null) {
            bgThread = HandlerThread("agentbus-qr-cam").also { it.start(); bgHandler = Handler(it.looper) }
        }
        if (ContextCompat.checkSelfPermission(this, Manifest.permission.CAMERA) != PackageManager.PERMISSION_GRANTED) {
            if (!permissionRefusee && !demandePermissionEnCours) {
                demandePermissionEnCours = true
                requestPermissions(arrayOf(Manifest.permission.CAMERA), REQ_CAMERA)
            }
            return
        }
        permissionRefusee = false
        ouvrirReglages.visibility = View.GONE
        demarrerSiPret()
    }

    override fun onPause() {
        enResume = false
        val threadEnAttente = if (cameraOuvertureEnCours) bgThread else null
        val handlerEnAttente = bgHandler
        fermerCamera()
        if (threadEnAttente == null) {
            bgThread?.quitSafely()
        } else {
            // A130 : laisser le HandlerThread vivant le temps que onOpened/onDisconnected/onError
            // ferme proprement la caméra ouverte en vol, puis quitter avec un délai maximal borné.
            threadsFermetureEnAttente.add(threadEnAttente)
            val posteDelai = handlerEnAttente?.postDelayed({
                if (threadsFermetureEnAttente.remove(threadEnAttente)) {
                    threadEnAttente.quitSafely()
                }
            }, DELAI_FERMETURE_CAMERA_EN_VOL_MS) ?: false
            if (!posteDelai) {
                threadsFermetureEnAttente.remove(threadEnAttente)
                threadEnAttente.quitSafely()
            }
        }
        bgThread = null
        bgHandler = null
        super.onPause()
    }

    override fun onRequestPermissionsResult(requestCode: Int, permissions: Array<out String>, grantResults: IntArray) {
        super.onRequestPermissionsResult(requestCode, permissions, grantResults)
        if (requestCode == REQ_CAMERA) {
            demandePermissionEnCours = false
            if (grantResults.firstOrNull() == PackageManager.PERMISSION_GRANTED) {
                permissionRefusee = false
                ouvrirReglages.visibility = View.GONE
                demarrerSiPret()
            } else {
                permissionRefusee = true
                val peutRedemander = shouldShowRequestPermissionRationale(Manifest.permission.CAMERA)
                if (peutRedemander) {
                    ouvrirReglages.visibility = View.GONE
                    afficherErreurCamera("Autorisation appareil photo refusée")
                } else {
                    ouvrirReglages.visibility = View.VISIBLE
                    afficherErreurCamera("Autorisation appareil photo refusée ou bloquée — activez-la dans les réglages")
                }
            }
        }
    }

    private fun relancerApresErreur() {
        if (ContextCompat.checkSelfPermission(this, Manifest.permission.CAMERA) != PackageManager.PERMISSION_GRANTED) {
            permissionRefusee = false
            if (!demandePermissionEnCours) {
                demandePermissionEnCours = true
                requestPermissions(arrayOf(Manifest.permission.CAMERA), REQ_CAMERA)
            }
            return
        }
        ouvrirReglages.visibility = View.GONE
        demarrerSiPret()
    }

    private fun demarrerSiPret() {
        if (!enResume) return
        if (ContextCompat.checkSelfPermission(this, Manifest.permission.CAMERA) != PackageManager.PERMISSION_GRANTED) return
        if (cameraDevice != null || cameraOuvertureEnCours) return
        if (!preview.isAvailable) return
        reessayer.visibility = View.GONE
        info.text = TEXTE_ACCUEIL
        cameraOuvertureEnCours = true
        val gen = ++sessionGeneration
        ouvrirCamera(gen)
    }

    @SuppressLint("MissingPermission")
    private fun ouvrirCamera(gen: Long) {
        try {
            val mgr = getSystemService(CameraManager::class.java)
                ?: return gererErreurCamera(gen, "Service appareil photo indisponible")
            val camId = mgr.cameraIdList.firstOrNull { id ->
                mgr.getCameraCharacteristics(id).get(CameraCharacteristics.LENS_FACING) == CameraCharacteristics.LENS_FACING_BACK
            } ?: mgr.cameraIdList.firstOrNull()
                ?: return gererErreurCamera(gen, "Aucun appareil photo disponible")

            val w = 1280
            val h = 720
            val reader = ImageReader.newInstance(w, h, ImageFormat.YUV_420_888, 2).apply {
                setOnImageAvailableListener({ r ->
                    val img = r.acquireLatestImage() ?: return@setOnImageAvailableListener
                    try {
                        if (!dejaTrouve.get() && gen == sessionGeneration) {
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
                    } catch (_: Throwable) {
                        // Une image illisible est simplement ignorée.
                    } finally {
                        img.close()
                    }
                }, bgHandler)
            }
            val threadCallback = bgThread
            val handlerCallback = bgHandler
            imageReader = reader
            mgr.openCamera(camId, object : CameraDevice.StateCallback() {
                override fun onOpened(camera: CameraDevice) {
                    if (!enResume || gen != sessionGeneration) {
                        runCatching { camera.close() }
                        cameraOuvertureEnCours = false
                        libererThreadSiOrphelin(threadCallback)
                        return
                    }
                    cameraDevice = camera
                    cameraOuvertureEnCours = false
                    try {
                        val st = preview.surfaceTexture
                            ?: return gererErreurCamera(gen, "Surface d'aperçu indisponible")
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
                                    if (!enResume || gen != sessionGeneration) {
                                        runCatching { session.close() }
                                        return
                                    }
                                    captureSession = session
                                    try {
                                        session.setRepeatingRequest(req.build(), null, bgHandler)
                                    } catch (t: Throwable) {
                                        gererErreurCamera(gen, "Impossible de démarrer l'aperçu", t)
                                    }
                                }

                                override fun onConfigureFailed(session: CameraCaptureSession) {
                                    gererErreurCamera(gen, "Configuration de l'appareil photo impossible")
                                }
                            },
                            bgHandler,
                        )
                    } catch (t: Throwable) {
                        gererErreurCamera(gen, "Erreur de préparation de l'appareil photo", t)
                    }
                }

                override fun onDisconnected(camera: CameraDevice) {
                    runCatching { camera.close() }
                    if (cameraDevice === camera) cameraDevice = null
                    libererThreadSiOrphelin(threadCallback)
                    gererErreurCamera(gen, "Appareil photo déconnecté")
                }

                override fun onError(camera: CameraDevice, error: Int) {
                    runCatching { camera.close() }
                    if (cameraDevice === camera) cameraDevice = null
                    libererThreadSiOrphelin(threadCallback)
                    gererErreurCamera(gen, "Erreur de l'appareil photo ($error)")
                }
            }, handlerCallback)
        } catch (t: Throwable) {
            libererThreadSiOrphelin(bgThread)
            gererErreurCamera(gen, "Impossible d'ouvrir l'appareil photo", t)
        }
    }

    private fun libererThreadSiOrphelin(threadCallback: HandlerThread?) {
        if (threadCallback == null) return
        if (threadsFermetureEnAttente.remove(threadCallback) || threadCallback !== bgThread) {
            threadCallback.quitSafely()
        }
    }

    private fun gererErreurCamera(gen: Long, message: String, cause: Throwable? = null) {
        val detail = cause?.message?.trim()?.takeIf { it.isNotEmpty() }
        val texteErreur = if (detail != null) "$message ($detail)" else message
        runOnUiThread {
            if (gen != sessionGeneration || !enResume) return@runOnUiThread
            fermerCamera()
            afficherErreurCamera(texteErreur)
        }
    }

    private fun afficherErreurCamera(message: String) {
        info.text = "$message. Appuyez sur « Réessayer »."
        reessayer.visibility = View.VISIBLE
    }

    private fun fermerCamera() {
        sessionGeneration++
        cameraOuvertureEnCours = false
        runCatching { captureSession?.close() }; captureSession = null
        runCatching { cameraDevice?.close() }; cameraDevice = null
        runCatching { imageReader?.close() }; imageReader = null
    }
}
