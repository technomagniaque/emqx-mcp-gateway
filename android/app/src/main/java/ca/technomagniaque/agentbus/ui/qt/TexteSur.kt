package ca.technomagniaque.agentbus.ui.qt

import java.time.Instant
import java.time.ZoneId
import java.time.format.DateTimeFormatter
import java.util.Locale

/**
 * Prépare un texte reçu avant de le donner à l'écran. Les balises restent telles quelles
 * (l'écran n'affiche que du texte brut) ; ce qui peut tromper l'œil devient visible.
 */
object TexteSur {
    const val MAX_MESSAGE = 16_000
    private const val REMPLACEMENT = '\uFFFD'
    private const val CODE = "[0-9A-HJKMNP-TV-Za-hjkmnp-tv-z]"
    private val PEM = Regex("-----BEGIN [^-]*-----[\\s\\S]*?(-----END [^-]*-----|$)")
    private val SECRET_LIEN = Regex("#d=\\S*", RegexOption.IGNORE_CASE)
    private val CODE_TIRETS = Regex("\\b$CODE{4}(-$CODE{4}){3}\\b")
    private val CODE_COLLE = Regex("\\b$CODE{16}\\b")

    /** Texte d'un message : garde les retours à la ligne, annonce une coupe. */
    fun message(brut: String, max: Int = MAX_MESSAGE): String {
        val court = couper(brut, max)
        val propre = nettoyer(court.replace("\r\n", "\n"), garderLignes = true)
        return if (court.length == brut.length) propre
        else "$propre\n[message coupé ici : ${brut.length} caractères au total]"
    }

    /** Nom ou adresse, sur une seule ligne. */
    fun nom(brut: String, max: Int = 200): String = nettoyer(couper(brut, max), garderLignes = false)

    /** Message d'erreur technique : sans lien d'invitation, code ni certificat. */
    fun technique(brut: String, max: Int = 1_000): String = message(
        brut.replace(PEM, "[certificat masqué]")
            .replace(SECRET_LIEN, "[masqué]")
            .replace(CODE_TIRETS, "[code masqué]")
            .replace(CODE_COLLE, "[code masqué]"),
        max,
    )

    private fun couper(s: String, max: Int): String {
        if (s.length <= max) return s
        val fin = if (s[max - 1].isHighSurrogate()) max - 1 else max
        return s.substring(0, fin)
    }

    private fun nettoyer(s: String, garderLignes: Boolean): String {
        val sb = StringBuilder(s.length)
        var i = 0
        while (i < s.length) {
            val c = s[i]
            if (c.isHighSurrogate() && i + 1 < s.length && s[i + 1].isLowSurrogate()) {
                sb.append(c).append(s[i + 1])
                i += 2
                continue
            }
            val trompeur = c.isSurrogate() || c in '\u202A'..'\u202E' || c in '\u2066'..'\u2069' ||
                c == '\u2028' || c == '\u2029' ||
                (c.isISOControl() && !(garderLignes && (c == '\n' || c == '\t')))
            sb.append(if (trompeur) REMPLACEMENT else c)
            i++
        }
        return sb.toString()
    }
}

/** Heure affichée au fuseau du téléphone (A131) ; le bus transporte de l'UTC. */
object HeureLocale {
    private val HORODATAGE_COMPLET = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss")
    private val HEURE = DateTimeFormatter.ofPattern("HH:mm")
    private val JOUR = DateTimeFormatter.ofPattern("d MMMM", Locale.FRENCH)
    private val JOUR_ANNEE = DateTimeFormatter.ofPattern("d MMMM yyyy", Locale.FRENCH)

    private val MIN_INSTANT = Instant.parse("1970-01-01T00:00:00Z")
    private val MAX_INSTANT = Instant.parse("9999-12-31T23:59:59.999999999Z")

    fun instant(iso: String): Instant? {
        val inst = runCatching { Instant.parse(iso) }.getOrNull()
            ?: runCatching { java.time.OffsetDateTime.parse(iso).toInstant() }.getOrNull()
            ?: return null
        return inst.takeIf { !it.isBefore(MIN_INSTANT) && !it.isAfter(MAX_INSTANT) }
    }

    /** Horodatage complet en heure locale (`yyyy-MM-dd HH:mm:ss`), ou texte brut en repli si invalide. */
    fun horodatageComplet(iso: String, fuseau: ZoneId = ZoneId.systemDefault()): String {
        val inst = instant(iso) ?: return iso
        return HORODATAGE_COMPLET.withZone(fuseau).format(inst)
    }

    fun heure(iso: String, fuseau: ZoneId): String = instant(iso)?.atZone(fuseau)?.format(HEURE).orEmpty()

    /** Vide pour aujourd'hui, « hier », sinon la date. */
    fun jour(iso: String, fuseau: ZoneId, maintenant: Instant): String {
        val date = instant(iso)?.atZone(fuseau)?.toLocalDate() ?: return ""
        val aujourdhui = maintenant.atZone(fuseau).toLocalDate()
        return when {
            date == aujourdhui -> ""
            date == aujourdhui.minusDays(1) -> "hier"
            date.year == aujourdhui.year -> date.format(JOUR)
            else -> date.format(JOUR_ANNEE)
        }
    }
}
