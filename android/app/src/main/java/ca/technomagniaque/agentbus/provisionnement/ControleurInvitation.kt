package ca.technomagniaque.agentbus.provisionnement

import java.security.MessageDigest
import java.time.Clock
import java.time.Instant

sealed class ResultatOuvertureInvitation {
    data class ApercuPret(
        val apercu: ApercuInvitationHumain,
        val invitation: InvitationProxy,
    ) : ResultatOuvertureInvitation()

    data object DejaTraitee : ResultatOuvertureInvitation()
    data class Expiree(val message: String) : ResultatOuvertureInvitation()
    data class Refusee(val raison: String) : ResultatOuvertureInvitation()
}

sealed class ResultatRejoindreInvitation {
    data class IndisponibleLot4b(val message: String) : ResultatRejoindreInvitation()
    data class AucuneInvitation(val message: String) : ResultatRejoindreInvitation()
}

/**
 * Contrôleur d'ouverture d'invitation (lots 4a / 4c — A1, A15, A18).
 *
 * - Ouvrir un lien `agentbus://` (ou un partage texte) ne fait **qu'afficher un résumé** :
 *   aucune écriture ni aucune reconnexion ne peuvent se produire avant l'appui explicite sur
 *   « Rejoindre » **et** la réussite de l'inscription réelle (lot 4b).
 * - Seule la **recréation** de l'activité (`estRecreation = true`, ex. rotation) déduplique
 *   l'`Intent` déjà affiché grâce à son empreinte SHA-256 non secrète. Un nouvel appui sur un
 *   lien (`estRecreation = false`) affiche toujours ce lien ou son refus.
 * - Après rotation, l'invitation secrète n'est plus en mémoire : « Rejoindre » reste désactivé
 *   et demande de rouvrir le lien.
 */
class ControleurInvitation(
    private val clock: Clock = Clock.systemUTC(),
) {
    private var invitationEnAttente: InvitationProxy? = null
    private var apercuCourant: ApercuInvitationHumain? = null
    private var derniereEmpreinteIntent: String? = null

    fun aInvitationEnAttente(): Boolean = invitationEnAttente != null

    fun apercuEnAttente(): ApercuInvitationHumain? = apercuCourant

    /**
     * Traite un `Intent` entrant.
     *
     * Si [estRecreation] est `true` (ex. rotation de l'écran) et que l'empreinte SHA-256 correspond
     * à celle du dernier `Intent` traité, retourne [ResultatOuvertureInvitation.DejaTraitee].
     * Un nouvel appui explicite sur un lien (`estRecreation = false`) est toujours traité.
     */
    fun ouvrirDepuisIntent(
        entree: String,
        now: Instant = clock.instant(),
        estRecreation: Boolean = false,
    ): ResultatOuvertureInvitation {
        val empreinte = sha256Hex(entree.trim())
        if (estRecreation && empreinte == derniereEmpreinteIntent) {
            return ResultatOuvertureInvitation.DejaTraitee
        }
        derniereEmpreinteIntent = empreinte
        return ouvrirLien(entree, now)
    }

    fun ouvrirLien(entree: String, now: Instant = clock.instant()): ResultatOuvertureInvitation {
        invitationEnAttente = null
        apercuCourant = null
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
        apercuCourant = apercu
        return ResultatOuvertureInvitation.ApercuPret(apercu, inv)
    }

    fun confirmerRejoindre(): ResultatRejoindreInvitation {
        if (invitationEnAttente == null) {
            val message = if (apercuCourant != null) {
                MESSAGE_ROUVRIR_APRES_ROTATION
            } else {
                "Ouvrez ou collez d'abord un lien d'invitation valide."
            }
            return ResultatRejoindreInvitation.AucuneInvitation(message)
        }
        return ResultatRejoindreInvitation.IndisponibleLot4b(MESSAGE_INSCRIPTION_INDISPONIBLE)
    }

    /** État non secret à sauvegarder lors d'une rotation d'écran (ne contient jamais le lien ni le code). */
    fun etatASauvegarder(): Map<String, String> = buildMap {
        derniereEmpreinteIntent?.let { put(CLE_DERNIERE_EMPREINTE, it) }
        apercuCourant?.let { apercu ->
            put(CLE_APERCU_TITRE, apercu.titre)
            put(CLE_APERCU_RESUME, apercu.resume)
            apercu.avertissement?.let { put(CLE_APERCU_AVERTISSEMENT, it) }
        }
    }

    fun restaurerEtat(etat: Map<String, String?>) {
        derniereEmpreinteIntent = etat[CLE_DERNIERE_EMPREINTE]?.trim()?.takeIf { it.isNotEmpty() }
        val titre = etat[CLE_APERCU_TITRE]
        val resume = etat[CLE_APERCU_RESUME]
        apercuCourant = if (!titre.isNullOrEmpty() && !resume.isNullOrEmpty()) {
            ApercuInvitationHumain(titre, resume, etat[CLE_APERCU_AVERTISSEMENT])
        } else {
            null
        }
        // Le code et l'invitation brute ne sont jamais conservés après rotation.
        invitationEnAttente = null
    }

    companion object {
        const val CLE_DERNIERE_EMPREINTE = "agentbus.derniere_invitation_sha256"
        const val CLE_APERCU_TITRE = "agentbus.apercu_titre"
        const val CLE_APERCU_RESUME = "agentbus.apercu_resume"
        const val CLE_APERCU_AVERTISSEMENT = "agentbus.apercu_avertissement"

        const val MESSAGE_ROUVRIR_APRES_ROTATION =
            "L'écran a été recréé : le lien secret n'est plus en mémoire. " +
                "Veuillez rouvrir le lien ou scanner à nouveau le QR code pour activer « Rejoindre »."

        const val MESSAGE_INSCRIPTION_INDISPONIBLE =
            "L'inscription réelle n'est pas encore disponible dans cette version (lot 4b). " +
                "Aucune configuration (broker, empreinte d'AC, zone) n'a été modifiée et aucune reconnexion n'a été lancée."

        private fun sha256Hex(valeur: String): String {
            val digest = MessageDigest.getInstance("SHA-256").digest(valeur.toByteArray(Charsets.UTF_8))
            return digest.joinToString("") { "%02x".format(it) }
        }
    }
}
