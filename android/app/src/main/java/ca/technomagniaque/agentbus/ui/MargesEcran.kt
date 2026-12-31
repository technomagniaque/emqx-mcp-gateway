package ca.technomagniaque.agentbus.ui

import android.app.Activity
import android.view.View
import android.widget.Button
import android.widget.FrameLayout
import android.widget.ScrollView
import android.widget.TextView
import androidx.core.view.ViewCompat
import androidx.core.view.WindowCompat
import androidx.core.view.WindowInsetsCompat

/**
 * Gestion centralisée des marges système (barres d'état et de navigation, encoche et clavier IME)
 * pour un affichage bord à bord lisible sous `targetSdk = 36` (A116).
 */
internal object MargesEcran {
    private val TYPE_MARGES: Int =
        WindowInsetsCompat.Type.systemBars() or
            WindowInsetsCompat.Type.displayCutout() or
            WindowInsetsCompat.Type.ime()

    fun appliquerSurRacine(activity: Activity, racine: View) {
        WindowCompat.setDecorFitsSystemWindows(activity.window, false)
        ViewCompat.setOnApplyWindowInsetsListener(racine) { vue, windowInsets ->
            val insets = windowInsets.getInsets(TYPE_MARGES)
            vue.setPadding(insets.left, insets.top, insets.right, insets.bottom)
            WindowInsetsCompat.CONSUMED
        }
        ViewCompat.requestApplyInsets(racine)
    }

    fun appliquerSurScroll(activity: Activity, scroll: ScrollView) {
        WindowCompat.setDecorFitsSystemWindows(activity.window, false)
        scroll.clipToPadding = true
        ViewCompat.setOnApplyWindowInsetsListener(scroll) { vue, windowInsets ->
            val insets = windowInsets.getInsets(TYPE_MARGES)
            vue.setPadding(insets.left, insets.top, insets.right, insets.bottom)
            WindowInsetsCompat.CONSUMED
        }
        ViewCompat.requestApplyInsets(scroll)
    }

    fun appliquerSurOverlayCamera(
        activity: Activity,
        root: View,
        info: TextView,
        annuler: Button,
        infoPadGauche: Int,
        infoPadHaut: Int,
        infoPadDroite: Int,
        infoPadBas: Int,
        annulerMargeBasse: Int,
        vueBasseSupplementaire: View? = null,
        margeBasseSupplementaire: Int = 0,
    ) {
        WindowCompat.setDecorFitsSystemWindows(activity.window, false)
        ViewCompat.setOnApplyWindowInsetsListener(root) { _, windowInsets ->
            val insets = windowInsets.getInsets(TYPE_MARGES)
            info.setPadding(
                infoPadGauche + insets.left,
                infoPadHaut + insets.top,
                infoPadDroite + insets.right,
                infoPadBas,
            )
            (annuler.layoutParams as? FrameLayout.LayoutParams)?.let { lp ->
                lp.leftMargin = insets.left
                lp.rightMargin = insets.right
                lp.bottomMargin = annulerMargeBasse + insets.bottom
                annuler.layoutParams = lp
            }
            (vueBasseSupplementaire?.layoutParams as? FrameLayout.LayoutParams)?.let { lp ->
                lp.leftMargin = insets.left
                lp.rightMargin = insets.right
                lp.bottomMargin = margeBasseSupplementaire + insets.bottom
                vueBasseSupplementaire.layoutParams = lp
            }
            WindowInsetsCompat.CONSUMED
        }
        ViewCompat.requestApplyInsets(root)
    }
}
