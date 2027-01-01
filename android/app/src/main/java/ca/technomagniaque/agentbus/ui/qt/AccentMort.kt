package ca.technomagniaque.agentbus.ui.qt

/**
 * Touches mortes d'un clavier physique : « ^ » puis « e » donnent « ê ».
 * [joindre] est `KeyEvent.getDeadChar` dans l'application ; il rend 0 si les deux ne vont pas ensemble.
 */
class AccentMort(private val joindre: (accent: Int, lettre: Int) -> Int) {
    private var accent = 0

    /** Caractère à écrire pour [brut], la valeur de `KeyEvent.getUnicodeChar` ; 0 s'il n'y en a pas. */
    fun composer(brut: Int): Int {
        if (brut == 0) return 0
        if (brut and ACCENT != 0) {
            accent = brut and ACCENT.inv()
            return 0
        }
        val compose = if (accent != 0) joindre(accent, brut) else 0
        accent = 0
        return if (compose != 0) compose else brut
    }

    private companion object {
        /** KeyCharacterMap.COMBINING_ACCENT. */
        const val ACCENT = Int.MIN_VALUE
    }
}
