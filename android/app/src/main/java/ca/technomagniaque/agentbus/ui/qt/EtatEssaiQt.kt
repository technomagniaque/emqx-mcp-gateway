package ca.technomagniaque.agentbus.ui.qt

/**
 * État immuable de l'écran minimal de preuve Qt Quick for Android (lot 0).
 * Aucun secret ni donnée sensible n'y figure.
 */
data class EtatEssaiQt(
    val nomApplication: String,
    val valeurKotlin: String,
    val nombreAppuis: Int,
    val etatRetour: String,
) {
    fun enregistrerAppui(): EtatEssaiQt {
        val suivant = nombreAppuis + 1
        return copy(
            nombreAppuis = suivant,
            etatRetour = "Retour reçu dans Kotlin ($suivant)",
        )
    }

    companion object {
        private const val NOM_PAR_DEFAUT = "AgentBus Qt"

        fun initial(
            nomApplication: String,
            sdkInt: Int,
            abiPrincipale: String,
        ): EtatEssaiQt {
            val nom = nomApplication.trim().ifEmpty { NOM_PAR_DEFAUT }
            val abi = abiPrincipale.trim().ifEmpty { "inconnue" }
            return EtatEssaiQt(
                nomApplication = nom,
                valeurKotlin = "Valeur envoyée par Kotlin : Android API $sdkInt ($abi)",
                nombreAppuis = 0,
                etatRetour = "",
            )
        }

        fun doitReplierSurAncienneInterface(
            statutErreur: Boolean,
            exception: Throwable?,
        ): Boolean = statutErreur || exception != null
    }
}
