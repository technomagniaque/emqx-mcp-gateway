package ca.technomagniaque.agentbus.ui

import kotlin.math.max

/** Calculs du scanner, sans Android : taille d'analyse, remplissage de l'écran et point touché. */
object GeometrieScanner {

    data class Taille(val largeur: Int, val hauteur: Int)

    /** 1920 x 1080 si le capteur l'offre, sinon la plus grande taille qui n'en dépasse pas la surface, sinon la plus petite. */
    fun choisirTaille(offertes: List<Taille>): Taille? {
        offertes.firstOrNull { it.largeur == 1920 && it.hauteur == 1080 }?.let { return it }
        val surface = { t: Taille -> t.largeur.toLong() * t.hauteur }
        return offertes.filter { surface(it) <= 1920L * 1080 }.maxByOrNull(surface) ?: offertes.minByOrNull(surface)
    }

    /** Échelles (x, y) à appliquer à une vue qui étire l'image debout, pour la remplir sans la déformer. */
    fun echelles(vueL: Int, vueH: Int, image: Taille, capteurCouche: Boolean): Pair<Float, Float> {
        val imL = if (capteurCouche) image.hauteur else image.largeur
        val imH = if (capteurCouche) image.largeur else image.hauteur
        val e = max(vueL.toFloat() / imL, vueH.toFloat() / imH)
        return imL * e / vueL to imH * e / vueH
    }

    /** Point de l'écran (0 à 1, image non déformée) vers le point du capteur (0 à 1), selon l'orientation du capteur. */
    fun versCapteur(x: Float, y: Float, orientation: Int): Pair<Float, Float> = when (orientation) {
        90 -> y to 1 - x
        180 -> 1 - x to 1 - y
        270 -> 1 - y to x
        else -> x to y
    }
}
