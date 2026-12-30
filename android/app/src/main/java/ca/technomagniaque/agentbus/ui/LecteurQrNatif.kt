package ca.technomagniaque.agentbus.ui

import android.graphics.Bitmap
import android.graphics.Rect
import android.util.Log
import java.nio.ByteBuffer
import zxingcpp.BarcodeReader

/** Lecture d'un QR par zxing-cpp : tourné, incliné, inversé, petit ou flou. Tout se passe sur l'appareil, sans réseau. */
class LecteurQrNatif {

    private val lecteur: BarcodeReader? = try {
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
        // UnsatisfiedLinkError est une Error : l'application reste utilisable avec le décodeur Java.
        Log.w(TAG, "lecteur natif indisponible, décodeur Java utilisé", e)
        null
    }

    private var image: Bitmap? = null

    /** [planY] : luminance sans remplissage de fin de ligne. */
    fun lire(planY: ByteArray, largeur: Int, hauteur: Int): String? {
        val natif = lecteur ?: return QrDecoder.decodePlanY(planY, largeur, hauteur)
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

    private companion object {
        const val TAG = "AgentBusQr"
    }
}
