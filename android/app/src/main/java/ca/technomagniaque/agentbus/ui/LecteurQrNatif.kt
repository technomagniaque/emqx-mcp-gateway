package ca.technomagniaque.agentbus.ui

import android.graphics.Bitmap
import android.graphics.Rect
import android.util.Log
import zxingcpp.BarcodeReader
import java.nio.ByteBuffer

/**
 * Lecture d'un QR code par `zxing-cpp` (`io.github.zxing-cpp:android:3.1.1`) :
 * tourné, incliné, inversé, petit ou flou. Tout se passe sur l'appareil, sans réseau.
 */
class LecteurQrNatif(
    private val decodeurTest: ((ByteArray, Int, Int) -> String?)? = null,
) {

    private val lecteur: BarcodeReader? = if (decodeurTest != null) {
        null
    } else {
        try {
            BarcodeReader(
                BarcodeReader.Options().apply {
                    formats = setOf(BarcodeReader.Format.QR_CODE)
                    tryHarder = true
                    tryRotate = true
                    tryInvert = true
                    tryDownscale = true
                    maxNumberOfSymbols = 1
                },
            )
        } catch (e: Throwable) {
            Log.w(TAG, "lecteur QR natif indisponible", e)
            null
        }
    }

    val estDisponible: Boolean
        get() = decodeurTest != null || lecteur != null

    private var image: Bitmap? = null

    /** [planY] : luminance sans remplissage de fin de ligne. */
    fun lire(planY: ByteArray, largeur: Int, hauteur: Int): String? {
        if (largeur <= 0 || hauteur <= 0 || planY.size < largeur * hauteur) return null
        decodeurTest?.let { return it(planY, largeur, hauteur) }
        val natif = lecteur ?: return null
        val bitmap = image?.takeIf { it.width == largeur && it.height == hauteur }
            ?: Bitmap.createBitmap(largeur, hauteur, Bitmap.Config.ALPHA_8).also { image = it }
        bitmap.copyPixelsFromBuffer(ByteBuffer.wrap(aligner(planY, largeur, hauteur, bitmap.rowBytes)))
        return natif.read(bitmap, Rect(), 0).firstNotNullOfOrNull { it.text?.takeIf(String::isNotEmpty) }
    }

    private fun aligner(planY: ByteArray, largeur: Int, hauteur: Int, pas: Int): ByteArray {
        if (pas == largeur) return planY
        val out = ByteArray(pas * hauteur)
        for (y in 0 until hauteur) planY.copyInto(out, y * pas, y * largeur, (y + 1) * largeur)
        return out
    }

    companion object {
        private const val TAG = "AgentBusQr"

        fun extrairePlanY(buffer: ByteBuffer, width: Int, height: Int, rowStride: Int): ByteArray {
            val out = ByteArray(width * height)
            if (rowStride == width) {
                buffer.rewind()
                buffer.get(out, 0, out.size)
            } else {
                val dup = buffer.duplicate()
                for (y in 0 until height) {
                    dup.position(y * rowStride)
                    dup.get(out, y * width, width)
                }
            }
            return out
        }
    }
}
