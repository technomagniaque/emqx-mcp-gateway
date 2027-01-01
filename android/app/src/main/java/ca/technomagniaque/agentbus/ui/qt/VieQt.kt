package ca.technomagniaque.agentbus.ui.qt

/**
 * Qt est-il encore utilisable dans ce processus ?
 *
 * Contournement d'un défaut de Qt 6.12.1 : en vue intégrée, Qt s'arrête avec l'activité, mais garde la
 * dernière étape de cet arrêt pour le prochain retour à l'écran. Elle s'exécute donc à la réouverture,
 * avec une classe Java déjà libérée, et le processus plante. BusService garde ce processus en vie.
 * L'activité ouvre alors l'ancienne interface au lieu de Qt.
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
