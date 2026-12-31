package ca.technomagniaque.agentbus.ui

import android.Manifest
import android.annotation.SuppressLint
import android.app.Activity
import android.content.Intent
import android.content.pm.PackageManager
import android.graphics.Color
import android.graphics.ImageFormat
import android.graphics.Matrix
import android.graphics.Rect
import android.graphics.SurfaceTexture
import android.hardware.camera2.CameraCaptureSession
import android.hardware.camera2.CameraCharacteristics
import android.hardware.camera2.CameraDevice
import android.hardware.camera2.CameraManager
import android.hardware.camera2.CameraMetadata
import android.hardware.camera2.CaptureRequest
import android.hardware.camera2.params.MeteringRectangle
import android.hardware.camera2.params.OutputConfiguration
import android.hardware.camera2.params.SessionConfiguration
import android.media.ImageReader
import android.net.Uri
import android.os.Bundle
import android.os.Handler
import android.os.HandlerThread
import android.os.Looper
import android.provider.Settings
import android.util.Log
import android.view.Gravity
import android.view.MotionEvent
import android.view.ScaleGestureDetector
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
import ca.technomagniaque.agentbus.provisionnement.LienInvitation
import java.util.Collections
import java.util.concurrent.Executor
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger

/**
 * Lecteur de QR code **dans l'application** (Camera2 + [LecteurQrNatif] `zxing-cpp`), afin de
 * lire directement `https://<site>/join#d=…` sans lien profond ni navigateur.
 *
 * Préserve la robustesse du cycle de vie (A126 : une seule ouverture à la fois et erreurs avec
 * « Réessayer » ; A128 : pas de boucle sur refus caméra et accès aux réglages ; A130 : fermeture
 * sûre si l'écran est quitté pendant l'ouverture ; A116 : marges système) tout en intégrant
 * l'analyse en 1920 × 1080, le cadre de visée, la lampe, le zoom, la netteté au toucher et les
 * messages de délai (A127).
 */
class QrScannerActivity : AppCompatActivity() {

    companion object {
        const val EXTRA_QR_TEXTE = "qr_texte"
        private const val TAG = "AgentBusQr"
        private const val REQ_CAMERA = 101
        private const val DELAI_FERMETURE_CAMERA_EN_VOL_MS = 2_000L
        private const val DELAI_SANS_IMAGE_MS = 4_000L
        private const val DELAI_SANS_LECTURE_MS = 10_000L
        private const val DELAI_RETOUR_AF_CONTINU_MS = 3_000L
        private val TAILLE_ANALYSE_DEFAUT = GeometrieScanner.Taille(1920, 1080)
        private const val TEXTE_ACCUEIL =
            "Placez le code QR d'invitation dans le cadre. Touchez l'écran pour refaire la netteté."
    }

    private lateinit var preview: TextureView
    private lateinit var info: TextView
    private lateinit var reessayer: Button
    private lateinit var ouvrirReglages: Button
    private lateinit var boutonLampe: Button
    private lateinit var boutonZoom: Button
    private val ui = Handler(Looper.getMainLooper())

    private var bgThread: HandlerThread? = null
    private var bgHandler: Handler? = null
    private var analyseThread: HandlerThread? = null
    private var analyseHandler: Handler? = null
    @Volatile private var cameraDevice: CameraDevice? = null
    @Volatile private var captureSession: CameraCaptureSession? = null
    @Volatile private var imageReader: ImageReader? = null
    @Volatile private var previewSurface: Surface? = null
    @Volatile private var activeTraits: CameraCharacteristics? = null
    @Volatile private var activeTaille: GeometrieScanner.Taille = TAILLE_ANALYSE_DEFAUT
    @Volatile private var activeRequete: CaptureRequest.Builder? = null
    @Volatile private var activeOrientation: Int = 90
    @Volatile private var enResume = false
    @Volatile private var demandePermissionEnCours = false
    @Volatile private var permissionRefusee = false
    @Volatile private var cameraOuvertureEnCours = false
    @Volatile private var sessionGeneration = 0L
    private var zoom = 1f
    private var lampe = false
    private val imagesRecues = AtomicInteger(0)
    private val dejaTrouve = AtomicBoolean(false)
    private val threadsFermetureEnAttente = Collections.synchronizedSet(mutableSetOf<HandlerThread>())
    private val lecteurQr by lazy { LecteurQrNatif() }

    @SuppressLint("ClickableViewAccessibility")
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val density = resources.displayMetrics.density
        val elevationCommandes = 4f * density
        val baseMargeBasse = (24 * density).toInt()
        val margeOutilsBasse = (76 * density).toInt()

        val root = FrameLayout(this).apply { setBackgroundColor(Color.BLACK) }
        preview = TextureView(this).apply {
            surfaceTextureListener = object : TextureView.SurfaceTextureListener {
                override fun onSurfaceTextureAvailable(surface: SurfaceTexture, w: Int, h: Int) = demarrerSiPret()
                override fun onSurfaceTextureSizeChanged(surface: SurfaceTexture, w: Int, h: Int) = ajusterApercu()
                override fun onSurfaceTextureDestroyed(surface: SurfaceTexture): Boolean {
                    fermerCamera()
                    return true
                }
                override fun onSurfaceTextureUpdated(surface: SurfaceTexture) = Unit
            }
        }
        val cadreVisee = CadreViseeView(this)
        info = TextView(this).apply {
            text = TEXTE_ACCUEIL
            textSize = 15f
            setTextColor(Color.WHITE)
            setBackgroundColor(Color.argb(170, 0, 0, 0))
            setPadding(32, 48, 32, 32)
            accessibilityLiveRegion = View.ACCESSIBILITY_LIVE_REGION_POLITE
            elevation = elevationCommandes
        }
        val annuler = Button(this).apply {
            text = "Annuler"
            elevation = elevationCommandes
            setOnClickListener {
                setResult(Activity.RESULT_CANCELED)
                finish()
            }
        }
        boutonLampe = Button(this).apply {
            text = "Lampe"
            visibility = View.GONE
            setOnClickListener {
                lampe = !lampe
                reglerEtRepeter()
            }
        }
        boutonZoom = Button(this).apply {
            text = "Zoom ×1"
            setOnClickListener {
                reglerZoom(if (zoom < 1.5f) 2f else if (zoom < 2.5f) 3f else 1f)
            }
        }
        val boutonsOutils = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER
            elevation = elevationCommandes
            addView(boutonLampe)
            addView(boutonZoom)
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
            elevation = elevationCommandes
            addView(reessayer, LinearLayout.LayoutParams(WRAP_CONTENT, WRAP_CONTENT))
            addView(ouvrirReglages, LinearLayout.LayoutParams(WRAP_CONTENT, WRAP_CONTENT))
        }

        // Conserver les indices 0 = TextureView, 1 = TextView (info), 2 = Button (Annuler) pour MargesEcranA116Test.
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
        root.addView(cadreVisee, FrameLayout.LayoutParams(MATCH_PARENT, MATCH_PARENT))
        root.addView(
            boutonsOutils,
            FrameLayout.LayoutParams(MATCH_PARENT, WRAP_CONTENT, Gravity.BOTTOM or Gravity.CENTER_HORIZONTAL).apply {
                bottomMargin = margeOutilsBasse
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
            vueBasseSupplementaire = boutonsOutils,
            margeBasseSupplementaire = margeOutilsBasse,
        )

        val pincement = ScaleGestureDetector(
            this,
            object : ScaleGestureDetector.SimpleOnScaleGestureListener() {
                override fun onScale(detector: ScaleGestureDetector): Boolean {
                    reglerZoom(zoom * detector.scaleFactor)
                    return true
                }
            },
        )
        var toucherMultiple = false
        preview.setOnTouchListener { _, ev ->
            pincement.onTouchEvent(ev)
            when (ev.actionMasked) {
                MotionEvent.ACTION_DOWN -> toucherMultiple = false
                MotionEvent.ACTION_POINTER_DOWN -> toucherMultiple = true
                MotionEvent.ACTION_UP -> if (!toucherMultiple) refaireNettete(ev.x, ev.y)
            }
            true
        }
    }

    override fun onResume() {
        super.onResume()
        enResume = true
        if (bgThread == null) {
            bgThread = HandlerThread("agentbus-qr-cam").also { it.start(); bgHandler = Handler(it.looper) }
        }
        if (analyseThread == null) {
            analyseThread = HandlerThread("agentbus-qr-lecture").also { it.start(); analyseHandler = Handler(it.looper) }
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
        analyseThread?.quitSafely()
        analyseThread = null
        analyseHandler = null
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
        fermerCamera()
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

            val traits = mgr.getCameraCharacteristics(camId)
            val taillesOffertes = traits.get(CameraCharacteristics.SCALER_STREAM_CONFIGURATION_MAP)
                ?.getOutputSizes(ImageFormat.YUV_420_888)
                .orEmpty()
                .map { GeometrieScanner.Taille(it.width, it.height) }
            val taille = if (taillesOffertes.isEmpty()) {
                TAILLE_ANALYSE_DEFAUT
            } else {
                GeometrieScanner.choisirTaille(taillesOffertes)
                    ?: return gererErreurCamera(gen, "Cet appareil photo ne fournit pas d'image à analyser")
            }

            activeTraits = traits
            activeTaille = taille
            activeOrientation = traits.get(CameraCharacteristics.SENSOR_ORIENTATION) ?: 90
            imagesRecues.set(0)
            boutonLampe.visibility =
                if (traits.get(CameraCharacteristics.FLASH_INFO_AVAILABLE) == true) View.VISIBLE else View.GONE
            ajusterApercu()

            val reader = ImageReader.newInstance(taille.largeur, taille.hauteur, ImageFormat.YUV_420_888, 2).apply {
                setOnImageAvailableListener({ r ->
                    if (!enResume || gen != sessionGeneration) return@setOnImageAvailableListener
                    try {
                        r.acquireLatestImage()?.use { img ->
                            imagesRecues.incrementAndGet()
                            if (dejaTrouve.get() || gen != sessionGeneration) return@use
                            val plane = img.planes[0]
                            val yBytes = LecteurQrNatif.extrairePlanY(plane.buffer, img.width, img.height, plane.rowStride)
                            lecteurQr.lire(yBytes, img.width, img.height)?.let { texte ->
                                traiterCodeLu(gen, texte)
                            }
                        }
                    } catch (t: Throwable) {
                        Log.w(TAG, "analyse image QR", t)
                    }
                }, analyseHandler ?: bgHandler)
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
                        st.setDefaultBufferSize(taille.largeur, taille.hauteur)
                        val pSurface = Surface(st).also { previewSurface = it }
                        val readerSurface = reader.surface
                        val req = camera.createCaptureRequest(CameraDevice.TEMPLATE_PREVIEW).apply {
                            addTarget(pSurface)
                            addTarget(readerSurface)
                        }
                        activeRequete = req
                        val rappelsSession = object : CameraCaptureSession.StateCallback() {
                            override fun onConfigured(session: CameraCaptureSession) {
                                if (!enResume || gen != sessionGeneration) {
                                    runCatching { session.close() }
                                    return
                                }
                                captureSession = session
                                reglerEtRepeter(gen = gen)
                            }

                            override fun onConfigureFailed(session: CameraCaptureSession) {
                                gererErreurCamera(
                                    gen,
                                    "Configuration de l'appareil photo impossible (${taille.largeur} x ${taille.hauteur})",
                                )
                            }
                        }
                        camera.createCaptureSession(
                            SessionConfiguration(
                                SessionConfiguration.SESSION_REGULAR,
                                listOf(OutputConfiguration(pSurface), OutputConfiguration(readerSurface)),
                                Executor { handlerCallback?.post(it) },
                                rappelsSession,
                            ),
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

            ui.postDelayed({
                if (enResume && gen == sessionGeneration && imagesRecues.get() == 0) {
                    info.text =
                        "L'appareil photo n'envoie aucune image. Fermez les autres applications qui l'utilisent, puis réessayez."
                }
            }, DELAI_SANS_IMAGE_MS)
            ui.postDelayed({
                if (enResume && gen == sessionGeneration && imagesRecues.get() > 0 && !dejaTrouve.get()) {
                    info.text =
                        "Aucun code lu après 10 secondes. Approchez ou éloignez le téléphone, essayez le zoom, " +
                        "ou annulez et saisissez l'adresse et le code."
                }
            }, DELAI_SANS_LECTURE_MS)
        } catch (t: Throwable) {
            libererThreadSiOrphelin(bgThread)
            gererErreurCamera(gen, "Impossible d'ouvrir l'appareil photo", t)
        }
    }

    internal fun traiterCodeLu(gen: Long, texte: String) {
        if (!enResume || gen != sessionGeneration) return
        if (runCatching { LienInvitation.analyserEntree(texte) }.isFailure) {
            ui.post {
                if (enResume && gen == sessionGeneration) {
                    info.text = "Ce code QR n'est pas une invitation."
                }
            }
            return
        }
        if (dejaTrouve.compareAndSet(false, true)) {
            ui.post {
                setResult(Activity.RESULT_OK, Intent().putExtra(EXTRA_QR_TEXTE, texte))
                finish()
            }
        }
    }

    private fun reglerEtRepeter(zone: MeteringRectangle? = null, gen: Long = sessionGeneration) {
        val traits = activeTraits ?: return
        val handler = bgHandler ?: return
        val (z, l) = zoom to lampe
        handler.post {
            val session = captureSession ?: return@post
            val req = activeRequete ?: return@post
            if (!enResume || gen != sessionGeneration) return@post
            try {
                val modes = traits.get(CameraCharacteristics.CONTROL_AF_AVAILABLE_MODES) ?: intArrayOf()
                val mode = when {
                    zone != null && CameraMetadata.CONTROL_AF_MODE_AUTO in modes -> CameraMetadata.CONTROL_AF_MODE_AUTO
                    CameraMetadata.CONTROL_AF_MODE_CONTINUOUS_PICTURE in modes -> CameraMetadata.CONTROL_AF_MODE_CONTINUOUS_PICTURE
                    else -> null
                }
                mode?.let { req.set(CaptureRequest.CONTROL_AF_MODE, it) }
                if ((traits.get(CameraCharacteristics.CONTROL_MAX_REGIONS_AF) ?: 0) > 0) {
                    req.set(CaptureRequest.CONTROL_AF_REGIONS, zone?.let { arrayOf(it) })
                }
                if ((traits.get(CameraCharacteristics.CONTROL_MAX_REGIONS_AE) ?: 0) > 0) {
                    req.set(CaptureRequest.CONTROL_AE_REGIONS, zone?.let { arrayOf(it) })
                }
                traits.get(CameraCharacteristics.CONTROL_ZOOM_RATIO_RANGE)?.let { req.set(CaptureRequest.CONTROL_ZOOM_RATIO, it.clamp(z)) }
                if (traits.get(CameraCharacteristics.FLASH_INFO_AVAILABLE) == true) {
                    req.set(CaptureRequest.FLASH_MODE, if (l) CameraMetadata.FLASH_MODE_TORCH else CameraMetadata.FLASH_MODE_OFF)
                }
                session.setRepeatingRequest(req.build(), null, handler)
                if (zone != null && mode == CameraMetadata.CONTROL_AF_MODE_AUTO) {
                    req.set(CaptureRequest.CONTROL_AF_TRIGGER, CameraMetadata.CONTROL_AF_TRIGGER_START)
                    session.capture(req.build(), null, handler)
                    req.set(CaptureRequest.CONTROL_AF_TRIGGER, CameraMetadata.CONTROL_AF_TRIGGER_IDLE)
                }
            } catch (t: Throwable) {
                gererErreurCamera(gen, "Impossible de régler l'aperçu", t)
            }
        }
    }

    private fun reglerZoom(voulu: Float) {
        val plage = activeTraits?.get(CameraCharacteristics.CONTROL_ZOOM_RATIO_RANGE) ?: return
        zoom = voulu.coerceIn(1f, plage.upper.coerceIn(1f, 5f))
        boutonZoom.text = "Zoom ×" + (Math.round(zoom * 10) / 10f).toString().removeSuffix(".0").replace('.', ',')
        reglerEtRepeter()
    }

    private fun refaireNettete(x: Float, y: Float) {
        val traits = activeTraits ?: return
        if (preview.width <= 0 || preview.height <= 0) return
        val actifs: Rect = traits.get(CameraCharacteristics.SENSOR_INFO_ACTIVE_ARRAY_SIZE) ?: return
        val point = floatArrayOf(x, y)
        Matrix().also { inverse -> if (!preview.getTransform(null).invert(inverse)) return }.mapPoints(point)
        val (cx, cy) = GeometrieScanner.versCapteur(
            (point[0] / preview.width).coerceIn(0f, 1f),
            (point[1] / preview.height).coerceIn(0f, 1f),
            activeOrientation,
        )
        val cote = minOf(actifs.width(), actifs.height()) / 6
        if (cote <= 0) return
        val gauche = (cx * actifs.width() - cote / 2f).toInt().coerceIn(0, actifs.width() - cote)
        val haut = (cy * actifs.height() - cote / 2f).toInt().coerceIn(0, actifs.height() - cote)
        val gen = sessionGeneration
        reglerEtRepeter(MeteringRectangle(gauche, haut, cote, cote, MeteringRectangle.METERING_WEIGHT_MAX - 1), gen)
        ui.postDelayed({ if (enResume && gen == sessionGeneration) reglerEtRepeter(gen = gen) }, DELAI_RETOUR_AF_CONTINU_MS)
    }

    private fun ajusterApercu() {
        if (preview.width == 0 || preview.height == 0) return
        val (sx, sy) = GeometrieScanner.echelles(preview.width, preview.height, activeTaille, activeOrientation % 180 == 90)
        preview.setTransform(Matrix().apply { setScale(sx, sy, preview.width / 2f, preview.height / 2f) })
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
        ui.removeCallbacksAndMessages(null)
        runCatching { captureSession?.close() }; captureSession = null
        runCatching { cameraDevice?.close() }; cameraDevice = null
        runCatching { imageReader?.close() }; imageReader = null
        runCatching { previewSurface?.release() }; previewSurface = null
        activeRequete = null
        activeTraits = null
    }
}
