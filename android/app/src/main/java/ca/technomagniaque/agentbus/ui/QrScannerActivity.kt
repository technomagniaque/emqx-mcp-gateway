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
import android.os.Bundle
import android.os.Handler
import android.os.HandlerThread
import android.os.Looper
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
import android.widget.Toast
import androidx.appcompat.app.AppCompatActivity
import androidx.core.content.ContextCompat
import androidx.core.view.ViewCompat
import androidx.core.view.WindowInsetsCompat
import ca.technomagniaque.agentbus.provisionnement.LienInvitation
import java.util.concurrent.Executor
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger

/**
 * Lecteur de QR code **dans l'application** (Camera2 + [LecteurQrNatif]), afin de lire directement
 * `https://<site>/join#d=…` sans lien profond ni navigateur. Aucune panne n'est muette : chaque échec s'affiche.
 */
class QrScannerActivity : AppCompatActivity() {

    companion object {
        const val EXTRA_QR_TEXTE = "qr_texte"
        private const val REQ_CAMERA = 101
        private const val TAG = "AgentBusQr"
        private const val DELAI_SANS_IMAGE_MS = 4_000L
        private const val DELAI_SANS_LECTURE_MS = 10_000L
        private const val CONSIGNE = "Placez le code QR d'invitation dans le cadre. Touchez l'écran pour refaire la netteté."
    }

    private lateinit var apercu: TextureView
    private lateinit var message: TextView
    private lateinit var boutonLampe: Button
    private lateinit var boutonZoom: Button
    private val ui = Handler(Looper.getMainLooper())

    /** Une ouverture de l'appareil photo ; une fois fermée, ses rappels tardifs ne font plus rien. */
    private inner class Prise(val id: String, val traits: CameraCharacteristics, val taille: GeometrieScanner.Taille) {
        val fil = HandlerThread("agentbus-qr-cam").apply { start() }
        val filAnalyse = HandlerThread("agentbus-qr-lecture").apply { start() }
        val main = Handler(fil.looper)
        val fermee = AtomicBoolean(false)
        val images = AtomicInteger(0)
        val orientation: Int = traits.get(CameraCharacteristics.SENSOR_ORIENTATION) ?: 90
        var camera: CameraDevice? = null
        var session: CameraCaptureSession? = null
        var requete: CaptureRequest.Builder? = null
        var lecteur: ImageReader? = null
        var surface: Surface? = null
    }

    private var prise: Prise? = null
    private var actif = false
    private var zoom = 1f
    private var lampe = false
    private val dejaTrouve = AtomicBoolean(false)
    private val lecteurQr by lazy { LecteurQrNatif() }

    @SuppressLint("ClickableViewAccessibility")
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val pad = (12 * resources.displayMetrics.density).toInt()
        apercu = TextureView(this)
        message = TextView(this).apply {
            text = CONSIGNE
            textSize = 16f
            setTextColor(Color.WHITE)
            setBackgroundColor(Color.argb(170, 0, 0, 0))
            setPadding(pad, pad, pad, pad)
            accessibilityLiveRegion = View.ACCESSIBILITY_LIVE_REGION_POLITE
        }
        boutonLampe = Button(this).apply {
            text = "Lampe"
            visibility = View.GONE
            setOnClickListener { lampe = !lampe; reglerEtRepeter() }
        }
        boutonZoom = Button(this).apply {
            text = "Zoom ×1"
            setOnClickListener { reglerZoom(if (zoom < 1.5f) 2f else if (zoom < 2.5f) 3f else 1f) }
        }
        val annuler = Button(this).apply { text = "Annuler"; setOnClickListener { finish() } }
        val boutons = LinearLayout(this).apply {
            gravity = Gravity.CENTER
            addView(boutonLampe); addView(boutonZoom); addView(annuler)
        }
        val commandes = FrameLayout(this).apply {
            addView(message, FrameLayout.LayoutParams(MATCH_PARENT, WRAP_CONTENT, Gravity.TOP))
            addView(boutons, FrameLayout.LayoutParams(MATCH_PARENT, WRAP_CONTENT, Gravity.BOTTOM))
        }
        val racine = FrameLayout(this).apply {
            setBackgroundColor(Color.BLACK)
            addView(apercu, FrameLayout.LayoutParams(MATCH_PARENT, MATCH_PARENT))
            addView(CadreViseeView(context), FrameLayout.LayoutParams(MATCH_PARENT, MATCH_PARENT))
            addView(commandes, FrameLayout.LayoutParams(MATCH_PARENT, MATCH_PARENT))
        }
        // Le texte et les boutons évitent la barre d'état, l'encoche et la barre de navigation ; l'image les dépasse.
        ViewCompat.setOnApplyWindowInsetsListener(commandes) { vue, marges ->
            val m = marges.getInsets(WindowInsetsCompat.Type.systemBars() or WindowInsetsCompat.Type.displayCutout())
            vue.setPadding(m.left, m.top, m.right, m.bottom + pad)
            WindowInsetsCompat.CONSUMED
        }
        setContentView(racine)

        val pincement = ScaleGestureDetector(this, object : ScaleGestureDetector.SimpleOnScaleGestureListener() {
            override fun onScale(detector: ScaleGestureDetector): Boolean {
                reglerZoom(zoom * detector.scaleFactor)
                return true
            }
        })
        var multiple = false
        apercu.setOnTouchListener { _, ev ->
            pincement.onTouchEvent(ev)
            when (ev.actionMasked) {
                MotionEvent.ACTION_DOWN -> multiple = false
                MotionEvent.ACTION_POINTER_DOWN -> multiple = true
                MotionEvent.ACTION_UP -> if (!multiple) refaireNettete(ev.x, ev.y)
            }
            true
        }
        apercu.surfaceTextureListener = object : TextureView.SurfaceTextureListener {
            override fun onSurfaceTextureAvailable(st: SurfaceTexture, w: Int, h: Int) = demarrer()
            override fun onSurfaceTextureSizeChanged(st: SurfaceTexture, w: Int, h: Int) = ajusterApercu()
            override fun onSurfaceTextureDestroyed(st: SurfaceTexture): Boolean {
                arreter()
                return true
            }
            override fun onSurfaceTextureUpdated(st: SurfaceTexture) = Unit
        }
    }

    override fun onResume() {
        super.onResume()
        actif = true
        if (ContextCompat.checkSelfPermission(this, Manifest.permission.CAMERA) != PackageManager.PERMISSION_GRANTED) {
            if (!isFinishing) requestPermissions(arrayOf(Manifest.permission.CAMERA), REQ_CAMERA)
            return
        }
        demarrer()
    }

    override fun onPause() {
        actif = false
        arreter()
        super.onPause()
    }

    override fun onRequestPermissionsResult(requestCode: Int, permissions: Array<out String>, grantResults: IntArray) {
        super.onRequestPermissionsResult(requestCode, permissions, grantResults)
        // Accord : onResume suit et démarre. Tableau vide : demande interrompue, onResume la refera.
        if (requestCode == REQ_CAMERA && grantResults.firstOrNull() == PackageManager.PERMISSION_DENIED) {
            Toast.makeText(this, "Autorisation appareil photo refusée", Toast.LENGTH_LONG).show()
            finish()
        }
    }

    /** Sans effet si l'écran est en pause, si l'aperçu n'est pas prêt ou si l'appareil photo est déjà ouvert. */
    @SuppressLint("MissingPermission")
    private fun demarrer() {
        if (!actif || prise != null || !apercu.isAvailable) return
        if (ContextCompat.checkSelfPermission(this, Manifest.permission.CAMERA) != PackageManager.PERMISSION_GRANTED) return
        try {
            val mgr = getSystemService(CameraManager::class.java) ?: return afficher("Aucun appareil photo disponible.")
            val ids = mgr.cameraIdList
            val id = ids.firstOrNull {
                mgr.getCameraCharacteristics(it).get(CameraCharacteristics.LENS_FACING) == CameraCharacteristics.LENS_FACING_BACK
            } ?: ids.firstOrNull() ?: return afficher("Aucun appareil photo disponible.")
            val traits = mgr.getCameraCharacteristics(id)
            val taille = GeometrieScanner.choisirTaille(
                traits.get(CameraCharacteristics.SCALER_STREAM_CONFIGURATION_MAP)
                    ?.getOutputSizes(ImageFormat.YUV_420_888).orEmpty()
                    .map { GeometrieScanner.Taille(it.width, it.height) },
            ) ?: return afficher("Cet appareil photo ne fournit pas d'image à analyser.")
            val p = Prise(id, traits, taille).also { prise = it }
            afficher(CONSIGNE)
            boutonLampe.visibility =
                if (traits.get(CameraCharacteristics.FLASH_INFO_AVAILABLE) == true) View.VISIBLE else View.GONE
            ajusterApercu()
            preparerLecture(p)
            mgr.openCamera(id, rappelsCamera(p), p.main)
            ui.postDelayed({
                if (p === prise && p.images.get() == 0) {
                    afficher("L'appareil photo n'envoie aucune image. Fermez les autres applications qui l'utilisent, puis réessayez.")
                }
            }, DELAI_SANS_IMAGE_MS)
            ui.postDelayed({
                if (p === prise && p.images.get() > 0 && !dejaTrouve.get()) {
                    afficher(
                        "Aucun code lu après 10 secondes. Approchez ou éloignez le téléphone, essayez le zoom, " +
                            "ou annulez et saisissez l'adresse et le code.",
                    )
                }
            }, DELAI_SANS_LECTURE_MS)
        } catch (e: Exception) {
            signaler("ouverture impossible", e)
            arreter()
        }
    }

    private fun preparerLecture(p: Prise) {
        val lecteur = ImageReader.newInstance(p.taille.largeur, p.taille.hauteur, ImageFormat.YUV_420_888, 2)
        p.lecteur = lecteur
        lecteur.setOnImageAvailableListener({ r ->
            if (p.fermee.get()) return@setOnImageAvailableListener
            try {
                r.acquireLatestImage()?.use { img ->
                    p.images.incrementAndGet()
                    if (dejaTrouve.get()) return@use
                    val plan = img.planes[0]
                    val y = QrDecoder.extrairePlanY(plan.buffer, img.width, img.height, plan.rowStride)
                    lecteurQr.lire(y, img.width, img.height)?.let { recevoir(p, it) }
                }
            } catch (e: Exception) {
                if (!p.fermee.get()) signaler("analyse de l'image", e)
            }
        }, Handler(p.filAnalyse.looper))
    }

    private fun recevoir(p: Prise, texte: String) {
        if (runCatching { LienInvitation.analyserEntree(texte) }.isFailure) {
            ui.post { if (p === prise) afficher("Ce code QR n'est pas une invitation.") }
            return
        }
        if (dejaTrouve.compareAndSet(false, true)) {
            ui.post {
                setResult(Activity.RESULT_OK, Intent().putExtra(EXTRA_QR_TEXTE, texte))
                finish()
            }
        }
    }

    private fun rappelsCamera(p: Prise) = object : CameraDevice.StateCallback() {
        override fun onOpened(camera: CameraDevice) {
            if (p.fermee.get()) return camera.close()
            p.camera = camera
            try {
                ouvrirSession(p, camera)
            } catch (e: Exception) {
                if (!p.fermee.get()) signaler("démarrage de l'image", e)
            }
        }

        override fun onDisconnected(camera: CameraDevice) {
            camera.close()
            if (!p.fermee.get()) afficher("Une autre application utilise l'appareil photo. Revenez en arrière, puis réessayez.")
        }

        override fun onError(camera: CameraDevice, error: Int) {
            camera.close()
            if (!p.fermee.get()) signaler("erreur n° $error", null)
        }
    }

    private fun ouvrirSession(p: Prise, camera: CameraDevice) {
        val st = apercu.surfaceTexture ?: return
        st.setDefaultBufferSize(p.taille.largeur, p.taille.hauteur)
        val surface = Surface(st).also { p.surface = it }
        val analyse = p.lecteur?.surface ?: return
        p.requete = camera.createCaptureRequest(CameraDevice.TEMPLATE_PREVIEW).apply {
            addTarget(surface)
            addTarget(analyse)
        }
        val rappels = object : CameraCaptureSession.StateCallback() {
            override fun onConfigured(session: CameraCaptureSession) {
                if (p.fermee.get()) return
                p.session = session
                reglerEtRepeter()
            }

            override fun onConfigureFailed(session: CameraCaptureSession) {
                if (!p.fermee.get()) signaler("réglage refusé (${p.taille.largeur} x ${p.taille.hauteur})", null)
            }
        }
        camera.createCaptureSession(
            SessionConfiguration(
                SessionConfiguration.SESSION_REGULAR,
                listOf(OutputConfiguration(surface), OutputConfiguration(analyse)),
                Executor { p.main.post(it) },
                rappels,
            ),
        )
    }

    /** Applique zoom, lampe et mise au point continue, ou autour de [zone] si l'écran a été touché. */
    private fun reglerEtRepeter(zone: MeteringRectangle? = null) {
        val p = prise ?: return
        val (z, l) = zoom to lampe
        p.main.post {
            val session = p.session ?: return@post
            val req = p.requete ?: return@post
            if (p.fermee.get()) return@post
            try {
                val modes = p.traits.get(CameraCharacteristics.CONTROL_AF_AVAILABLE_MODES) ?: intArrayOf()
                val mode = when {
                    zone != null && CameraMetadata.CONTROL_AF_MODE_AUTO in modes -> CameraMetadata.CONTROL_AF_MODE_AUTO
                    CameraMetadata.CONTROL_AF_MODE_CONTINUOUS_PICTURE in modes -> CameraMetadata.CONTROL_AF_MODE_CONTINUOUS_PICTURE
                    else -> null
                }
                mode?.let { req.set(CaptureRequest.CONTROL_AF_MODE, it) }
                if ((p.traits.get(CameraCharacteristics.CONTROL_MAX_REGIONS_AF) ?: 0) > 0) {
                    req.set(CaptureRequest.CONTROL_AF_REGIONS, zone?.let { arrayOf(it) })
                }
                if ((p.traits.get(CameraCharacteristics.CONTROL_MAX_REGIONS_AE) ?: 0) > 0) {
                    req.set(CaptureRequest.CONTROL_AE_REGIONS, zone?.let { arrayOf(it) })
                }
                p.traits.get(CameraCharacteristics.CONTROL_ZOOM_RATIO_RANGE)?.let { req.set(CaptureRequest.CONTROL_ZOOM_RATIO, it.clamp(z)) }
                if (p.traits.get(CameraCharacteristics.FLASH_INFO_AVAILABLE) == true) {
                    req.set(CaptureRequest.FLASH_MODE, if (l) CameraMetadata.FLASH_MODE_TORCH else CameraMetadata.FLASH_MODE_OFF)
                }
                session.setRepeatingRequest(req.build(), null, p.main)
                if (zone != null && mode == CameraMetadata.CONTROL_AF_MODE_AUTO) {
                    req.set(CaptureRequest.CONTROL_AF_TRIGGER, CameraMetadata.CONTROL_AF_TRIGGER_START)
                    session.capture(req.build(), null, p.main)
                    req.set(CaptureRequest.CONTROL_AF_TRIGGER, CameraMetadata.CONTROL_AF_TRIGGER_IDLE)
                }
            } catch (e: Exception) {
                if (!p.fermee.get()) signaler("réglage de l'image", e)
            }
        }
    }

    private fun reglerZoom(voulu: Float) {
        val plage = prise?.traits?.get(CameraCharacteristics.CONTROL_ZOOM_RATIO_RANGE) ?: return
        zoom = voulu.coerceIn(1f, plage.upper.coerceIn(1f, 5f))
        boutonZoom.text = "Zoom ×" + (Math.round(zoom * 10) / 10f).toString().removeSuffix(".0").replace('.', ',')
        reglerEtRepeter()
    }

    private fun refaireNettete(x: Float, y: Float) {
        val p = prise ?: return
        val actifs: Rect = p.traits.get(CameraCharacteristics.SENSOR_INFO_ACTIVE_ARRAY_SIZE) ?: return
        val point = floatArrayOf(x, y)
        Matrix().also { inverse -> if (!apercu.getTransform(null).invert(inverse)) return }.mapPoints(point)
        val (cx, cy) = GeometrieScanner.versCapteur(
            (point[0] / apercu.width).coerceIn(0f, 1f), (point[1] / apercu.height).coerceIn(0f, 1f), p.orientation,
        )
        val cote = minOf(actifs.width(), actifs.height()) / 6
        val gauche = (cx * actifs.width() - cote / 2f).toInt().coerceIn(0, actifs.width() - cote)
        val haut = (cy * actifs.height() - cote / 2f).toInt().coerceIn(0, actifs.height() - cote)
        reglerEtRepeter(MeteringRectangle(gauche, haut, cote, cote, MeteringRectangle.METERING_WEIGHT_MAX - 1))
        // Puis retour à la mise au point continue : l'image reste nette si le téléphone bouge ensuite.
        ui.postDelayed({ if (p === prise) reglerEtRepeter() }, 3_000)
    }

    private fun ajusterApercu() {
        val p = prise ?: return
        if (apercu.width == 0 || apercu.height == 0) return
        val (sx, sy) = GeometrieScanner.echelles(apercu.width, apercu.height, p.taille, p.orientation % 180 == 90)
        apercu.setTransform(Matrix().apply { setScale(sx, sy, apercu.width / 2f, apercu.height / 2f) })
    }

    private fun arreter() {
        val p = prise ?: return
        prise = null
        p.fermee.set(true)
        ui.removeCallbacksAndMessages(null)
        p.main.post {
            runCatching { p.session?.close() }
            runCatching { p.camera?.close() }
            runCatching { p.lecteur?.close() }
            runCatching { p.surface?.release() }
            p.filAnalyse.quitSafely()
            p.fil.quitSafely()
        }
    }

    private fun afficher(texte: String) = runOnUiThread { message.text = texte }

    private fun signaler(quoi: String, e: Exception?) {
        Log.w(TAG, quoi, e)
        afficher("Appareil photo : $quoi${e?.message?.let { " ($it)" }.orEmpty()}. Annulez, puis saisissez l'adresse et le code.")
    }
}
