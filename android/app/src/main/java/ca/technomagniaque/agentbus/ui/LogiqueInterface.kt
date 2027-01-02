package ca.technomagniaque.agentbus.ui

import android.content.Context
import android.content.Intent
import android.os.Build
import ca.technomagniaque.agentbus.crypto.KeystoreManager
import ca.technomagniaque.agentbus.federation.LectureStricteProtocole
import ca.technomagniaque.agentbus.federation.MaZone
import ca.technomagniaque.agentbus.federation.MaZoneStore
import ca.technomagniaque.agentbus.federation.ZoneIllisibleException
import ca.technomagniaque.agentbus.mqtt.BusService
import ca.technomagniaque.agentbus.mqtt.BusState
import ca.technomagniaque.agentbus.mqtt.StatutListeAgents
import ca.technomagniaque.agentbus.provisionnement.AndroidAttestationAppareil
import ca.technomagniaque.agentbus.provisionnement.AndroidFournisseurCles
import ca.technomagniaque.agentbus.provisionnement.ClientHttpsTls13
import ca.technomagniaque.agentbus.provisionnement.ClientInscription
import ca.technomagniaque.agentbus.provisionnement.ControleurInvitation
import ca.technomagniaque.agentbus.provisionnement.PlanificateurWorkManager
import ca.technomagniaque.agentbus.provisionnement.ResultatRejoindreControleur

/** Issue d'un envoi de message simple. */
sealed class ResultatEnvoiMessage {
    data class Parti(val idBus: String?) : ResultatEnvoiMessage()
    data class Refuse(val raison: String) : ResultatEnvoiMessage()
}

/** Zone lue sur le téléphone ; [erreur] est renseignée quand le fichier est illisible. */
data class LectureZone(val zone: MaZone?, val erreur: String?)

/** État d'affichage commun de la liste d'agents en ligne dans les deux interfaces (A132). */
enum class EtatListeAgentsUi(val codeQt: String, val texteFrancais: String) {
    RECUE("recue", ""),
    VIDE("vide", "Aucun agent n'est en ligne."),
    NON_RECUE("non_recue", "Liste pas encore reçue."),
    NON_PERMISE(
        "non_permise",
        "Votre zone ne donne pas cette liste aux téléphones. Vous pouvez quand même écrire à vos agents.",
    ),
}

/** Logique commune à l'interface native et à l'interface Qt, sans aucun affichage. */
object LogiqueInterface {
    const val OBSTACLE_ZONE_ILLISIBLE =
        "La zone enregistrée est illisible. Appuyez d'abord sur « Effacer et recommencer »."
    const val OBSTACLE_ZONE_EXISTANTE =
        "Une zone est déjà configurée. Quittez-la d'abord pour en rejoindre une autre."

    /**
     * Source unique pour classer l'état de la liste des agents (A132) : une liste reçue avant
     * une coupure n'est plus à jour et redevient « non reçue ».
     */
    fun etatListeAgents(b: BusState): EtatListeAgentsUi = when {
        b.statutListeAgents == StatutListeAgents.NON_PERMISE -> EtatListeAgentsUi.NON_PERMISE
        b.connection != "connecté" -> EtatListeAgentsUi.NON_RECUE
        b.statutListeAgents == StatutListeAgents.NON_RECUE && b.agents.isEmpty() -> EtatListeAgentsUi.NON_RECUE
        b.agents.isEmpty() -> EtatListeAgentsUi.VIDE
        else -> EtatListeAgentsUi.RECUE
    }

    /**
     * Intention d'ouverture de l'interface principale de la variante installée (EssaiQtActivity
     * dans essaiQt, MainActivity ailleurs) pour ramener la tâche existante au premier plan.
     */
    fun intentionOuvertureApplication(context: Context): Intent {
        val lancement = runCatching {
            context.packageManager?.getLaunchIntentForPackage(context.packageName)
        }.getOrNull()
        val comp = lancement?.component
        if (lancement != null && comp != null &&
            comp.packageName == context.packageName &&
            comp.className.startsWith("ca.technomagniaque.agentbus.")
        ) {
            lancement.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            return lancement
        }
        return Intent(context, MainActivity::class.java).apply {
            addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        }
    }

    fun creerClientInscription(context: Context): ClientInscription {
        val app = context.applicationContext
        val km by lazy { KeystoreManager() }
        return ClientInscription(
            transport = ClientHttpsTls13(),
            fournisseurClesParMachine = { machine -> AndroidFournisseurCles(app, machine, km) },
            fournisseurAttestationParMachine = { AndroidAttestationAppareil(km) },
            planificateur = PlanificateurWorkManager(app),
        )
    }

    fun lireZone(context: Context): LectureZone = try {
        LectureZone(MaZoneStore(context).charger(), null)
    } catch (e: ZoneIllisibleException) {
        LectureZone(null, e.message ?: "configuration de zone illisible")
    }

    fun demarrerZone(context: Context) {
        PlanificateurWorkManager(context.applicationContext).assurerTachePeriodique()
        BusService.start(context)
    }

    fun nomAppareil(): String = "${Build.MANUFACTURER} ${Build.MODEL}".trim().ifEmpty { "Android" }

    /** Inscription confirmée par l'utilisateur ; à appeler hors du fil principal. */
    fun inscrire(context: Context, controleur: ControleurInvitation, nomAppareil: String): ResultatRejoindreControleur {
        val store = MaZoneStore(context)
        return controleur.confirmerRejoindre(
            nomAppareil = nomAppareil,
            verifierAvantEcriture = { store.verifierNouvelleZoneAutorisee() },
            enregistrerZone = { zone -> store.enregistrerNouvelleZone(zone) },
        )
    }

    fun envoyerMessage(dest: String, texte: String, zoneCible: String?, sujet: String?): ResultatEnvoiMessage = try {
        zoneCible?.let { LectureStricteProtocole.identifiant(it, "zone_destination") }
        sujet?.let { LectureStricteProtocole.sujet(it, "sujet") }
        val avant = BusService.state.value.messagesEnAttenteIds.toSet()
        if (BusService.send(dest, texte, zoneCible = zoneCible, sujet = sujet)) {
            ResultatEnvoiMessage.Parti(BusService.state.value.messagesEnAttenteIds.singleOrNull { it !in avant })
        } else {
            ResultatEnvoiMessage.Refuse(BusService.state.value.lastError ?: "envoi impossible : non connecté")
        }
    } catch (e: Exception) {
        ResultatEnvoiMessage.Refuse(e.message ?: "paramètres d'envoi invalides")
    }
}
