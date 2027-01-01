package ca.technomagniaque.agentbus.ui.qt

/**
 * Qt est-il encore utilisable dans ce processus ?
 *
 * Contournement d'un défaut de Qt 6.12.1 : en vue intégrée, Qt s'arrête avec l'activité et plante si on
 * le redémarre dans le même processus (isQtApplication utilise une classe Java déjà libérée). Or
 * BusService garde le processus en vie. L'activité ouvre donc l'ancienne interface au lieu de Qt.
 *
 * Pour le retirer quand Qt sera corrigé : supprimer cette classe, ses essais et ses deux usages dans
 * EssaiQtActivity, ainsi que `retourRacineEnArrierePlan`, puis rejouer Retour et réouverture.
 */
class VieQt {
    var utilisable = true
        private set

    /** Qt survit à un changement de configuration : l'activité est recréée aussitôt. */
    fun activiteDetruite(qtCharge: Boolean, changementConfiguration: Boolean) {
        if (qtCharge && !changementConfiguration) utilisable = false
    }
}
