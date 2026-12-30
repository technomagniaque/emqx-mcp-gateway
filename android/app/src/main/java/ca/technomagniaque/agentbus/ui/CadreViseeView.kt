package ca.technomagniaque.agentbus.ui

import android.content.Context
import android.graphics.Canvas
import android.graphics.Color
import android.graphics.Paint
import android.graphics.Path
import android.graphics.RectF
import android.view.View
import kotlin.math.min

/** Cadre de visée : guide seulement, toute l'image est analysée. */
class CadreViseeView(context: Context) : View(context) {
    private val d = resources.displayMetrics.density
    private val voile = Paint().apply { color = Color.argb(110, 0, 0, 0) }
    private val trait = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        color = Color.WHITE
        style = Paint.Style.STROKE
        strokeWidth = 3 * d
    }

    override fun onDraw(canvas: Canvas) {
        val c = min(width, height) * 0.8f
        val r = RectF((width - c) / 2, (height - c) / 2, (width + c) / 2, (height + c) / 2)
        val dehors = Path().apply {
            fillType = Path.FillType.EVEN_ODD
            addRect(0f, 0f, width.toFloat(), height.toFloat(), Path.Direction.CW)
            addRoundRect(r, 16 * d, 16 * d, Path.Direction.CW)
        }
        canvas.drawPath(dehors, voile)
        canvas.drawRoundRect(r, 16 * d, 16 * d, trait)
    }
}
