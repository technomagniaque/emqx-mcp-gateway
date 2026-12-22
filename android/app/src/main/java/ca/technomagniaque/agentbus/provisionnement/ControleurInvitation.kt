package ca.technomagniaque.agentbus.provisionnement

import java.time.Clock
import java.time.Instant

sealed class ResultatOuvertureInvitation {
    data class ApercuPret(
        val apercu: ApercuInvitationHumain,
        val invitation: InvitationProxy,
    ) : ResultatOuvertureInvitation()

    data class Expiree(val message: String) : ResultatOuvertureInvitation()
    data class Refusee(val raison: String) : ResultatOuvertureInvitation()
}

sealed class ResultatRejoindreInvitation {
    data class IndisponibleLot4b(val message: String) : ResultatRejoindreInvitation()
    data class AucuneInvitation(val message: String) : ResultatRejoindreInvitation()
}

/**
 * Contrôleur d'ouverture d'invitation (lot 4a — A1).
 *
 * Ouvrir un lien `agentbus://` (ou un partage texte) ne fait **qu'afficher un résumé** :
 * aucune écriture (broker, empreinte d'AC, zone) et aucune reconnexion ne peuvent se produire
 * avant l'appui explicite sur « Rejoindre » **et** la réussite de l'inscription réelle (lot 4b).
 */
class ControleurInvitation(
    private val clock: Clock = Clock.systemUTC(),
) {
    private var invitationEnAttente: InvitationProxy? = null

    fun aInvitationEnAttente(): Boolean = invitationEnAttente != null

    fun ouvrirLien(entree: String, now: Instant = clock.instant()): ResultatOuvertureInvitation {
        invitationEnAttente = null
        val inv = try {
            InvitationProxy.analyserEntreeUtilisateur(entree)
        } catch (e: Exception) {
            return ResultatOuvertureInvitation.Refusee(e.message ?: "invitation invalide")
        }
        if (inv.estExpiree(now)) {
            return ResultatOuvertureInvitation.Expiree(
                "Ce lien d'invitation a expiré (${inv.expire}). Demandez un nouveau QR code à l'administrateur."
            )
        }
        val apercu = AssistantConfigurationSimple.preparerApercuHumain(inv)
        invitationEnAttente = inv
        return ResultatOuvertureInvitation.ApercuPret(apercu, inv)
    }

    fun confirmerRejoindre(): ResultatRejoindreInvitation {
        if (invitationEnAttente == null) {
            return ResultatRejoindreInvitation.AucuneInvitation(
                "Ouvrez ou collez d'abord un lien d'invitation valide."
            )
        }
        return ResultatRejoindreInvitation.IndisponibleLot4b(MESSAGE_INSCRIPTION_INDISPONIBLE)
    }

    companion object {
        const val MESSAGE_INSCRIPTION_INDISPONIBLE =
            "L'inscription réelle n'est pas encore disponible dans cette version (lot 4b). " +
                "Aucune configuration (broker, empreinte d'AC, zone) n'a été modifiée et aucune reconnexion n'a été lancée."
    }
}
