package ca.technomagniaque.agentbus.ui.qt

/**
 * Qt est-il encore utilisable dans ce processus ?
 *
 * Contournement d'un défaut de Qt 6.12.1 : en vue intégrée, Qt s'arrête avec l'activité, mais garde la
 * dernière étape de cet arrêt pour le prochain retour à l'écran. Elle s'exécute donc à la réouverture,
 * avec une classe Java déjà libérée, et le processus plante. BusService garde ce processus en vie.
 * L'activité ouvre alors l'ancienne interface au lieu de Qt.
 *
 * Une seule activité à la fois peut porter Qt : la fin de l'une l'arrêterait aussi pour l'autre. Android
 * peut en créer deux, par exemple si l'icône est touchée alors que l'ancienne interface est au-dessus.
 *
 * Pour le retirer quand Qt sera corrigé : supprimer cette classe, ses essais et ses deux usages dans
 * EssaiQtActivity, ainsi que `retourRacineEnArrierePlan`, puis rejouer Retour et réouverture.
 */
class VieQt {
    private var arrete = false
    private var occupe = false

    /** À appeler avant de charger Qt. Faux : ouvrir l'ancienne interface. */
    fun reserver(): Boolean {
        if (arrete || occupe) return false
        occupe = true
        return true
    }

    /**
     * Fin de l'activité qui avait réservé Qt, même si l'écran n'avait pas fini de démarrer.
     * Qt survit à un changement de configuration : l'activité est recréée aussitôt.
     */
    fun liberer(changementConfiguration: Boolean) {
        occupe = false
        if (!changementConfiguration) arrete = true
    }
}
