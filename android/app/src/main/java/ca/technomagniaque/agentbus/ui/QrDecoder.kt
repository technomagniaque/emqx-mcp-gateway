package ca.technomagniaque.agentbus.ui

import com.google.zxing.BarcodeFormat
import com.google.zxing.BinaryBitmap
import com.google.zxing.DecodeHintType
import com.google.zxing.NotFoundException
import com.google.zxing.PlanarYUVLuminanceSource
import com.google.zxing.common.HybridBinarizer
import com.google.zxing.qrcode.QRCodeReader
import java.nio.ByteBuffer

/** Décodeur QR pur utilisant ZXing (`QRCodeReader`), testable sur JVM à partir du plan Y (luminance). */
object QrDecoder {

    private val HINTS = mapOf(
        DecodeHintType.POSSIBLE_FORMATS to listOf(BarcodeFormat.QR_CODE),
        DecodeHintType.TRY_HARDER to true,
    )

    fun decodePlanY(
        planY: ByteArray,
        width: Int,
        height: Int,
    ): String? {
        if (width <= 0 || height <= 0 || planY.size < width * height) return null
        val source = PlanarYUVLuminanceSource(
            planY,
            width,
            height,
            0,
            0,
            width,
            height,
            false,
        )
        val bitmap = BinaryBitmap(HybridBinarizer(source))
        val reader = QRCodeReader()
        return try {
            reader.decode(bitmap, HINTS).text
        } catch (_: NotFoundException) {
            null
        } catch (_: Exception) {
            null
        } finally {
            reader.reset()
        }
    }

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
