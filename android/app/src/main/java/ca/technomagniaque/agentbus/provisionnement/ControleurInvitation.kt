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
 * Contrôleur d'ouverture d'invitation (lot 4a — A1 & A15).
 *
 * - Ouvrir un lien `agentbus://` (ou un partage texte) ne fait **qu'afficher un résumé** :
 *   aucune écriture (broker, empreinte d'AC, zone) et aucune reconnexion ne peuvent se produire
 *   avant l'appui explicite sur « Rejoindre » **et** la réussite de l'inscription réelle (lot 4b).
 * - Une invitation reçue par `Intent` est traitée **une seule fois** (rotation incluse) grâce
 *   à une empreinte SHA-256 non secrète conservée dans l'état d'instance (jamais le lien ni le code).
 */
class ControleurInvitation(
    private val clock: Clock = Clock.systemUTC(),
) {
    private var invitationEnAttente: InvitationProxy? = null
    private var apercuCourant: ApercuInvitationHumain? = null
    private val empreintesTraitees = ArrayDeque<String>()

    fun aInvitationEnAttente(): Boolean = apercuCourant != null

    fun apercuEnAttente(): ApercuInvitationHumain? = apercuCourant

    /** Traite un `Intent` entrant une seule fois (déduplication par SHA-256, y compris après rotation). */
    fun ouvrirDepuisIntent(entree: String, now: Instant = clock.instant()): ResultatOuvertureInvitation {
        val empreinte = sha256Hex(entree.trim())
        if (empreinte in empreintesTraitees) {
            return ResultatOuvertureInvitation.DejaTraitee
        }
        enregistrerEmpreinte(empreinte)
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
        if (apercuCourant == null) {
            return ResultatRejoindreInvitation.AucuneInvitation(
                "Ouvrez ou collez d'abord un lien d'invitation valide."
            )
        }
        return ResultatRejoindreInvitation.IndisponibleLot4b(MESSAGE_INSCRIPTION_INDISPONIBLE)
    }

    /** État non secret à sauvegarder lors d'une rotation d'écran (ne contient jamais le lien ni le code). */
    fun etatASauvegarder(): Map<String, String> = buildMap {
        if (empreintesTraitees.isNotEmpty()) {
            put(CLE_EMPREINTES, empreintesTraitees.joinToString(","))
        }
        apercuCourant?.let { apercu ->
            put(CLE_APERCU_TITRE, apercu.titre)
            put(CLE_APERCU_RESUME, apercu.resume)
            apercu.avertissement?.let { put(CLE_APERCU_AVERTISSEMENT, it) }
        }
    }

    fun restaurerEtat(etat: Map<String, String?>) {
        empreintesTraitees.clear()
        etat[CLE_EMPREINTES]
            ?.split(',')
            ?.map { it.trim() }
            ?.filter { it.isNotEmpty() }
            ?.takeLast(MAX_EMPREINTES)
            ?.forEach { empreintesTraitees.addLast(it) }

        val titre = etat[CLE_APERCU_TITRE]
        val resume = etat[CLE_APERCU_RESUME]
        apercuCourant = if (!titre.isNullOrEmpty() && !resume.isNullOrEmpty()) {
            ApercuInvitationHumain(titre, resume, etat[CLE_APERCU_AVERTISSEMENT])
        } else {
            null
        }
        // Le code et l'invitation brute ne sont jamais restaurés depuis savedInstanceState.
        invitationEnAttente = null
    }

    private fun enregistrerEmpreinte(empreinte: String) {
        if (empreintesTraitees.size >= MAX_EMPREINTES) {
            empreintesTraitees.removeFirst()
        }
        empreintesTraitees.addLast(empreinte)
    }

    companion object {
        const val MAX_EMPREINTES = 32
        const val CLE_EMPREINTES = "agentbus.invitations_traitees_sha256"
        const val CLE_APERCU_TITRE = "agentbus.apercu_titre"
        const val CLE_APERCU_RESUME = "agentbus.apercu_resume"
        const val CLE_APERCU_AVERTISSEMENT = "agentbus.apercu_avertissement"

        const val MESSAGE_INSCRIPTION_INDISPONIBLE =
            "L'inscription réelle n'est pas encore disponible dans cette version (lot 4b). " +
                "Aucune configuration (broker, empreinte d'AC, zone) n'a été modifiée et aucune reconnexion n'a été lancée."

        private fun sha256Hex(valeur: String): String {
            val digest = MessageDigest.getInstance("SHA-256").digest(valeur.toByteArray(Charsets.UTF_8))
            return digest.joinToString("") { "%02x".format(it) }
        }
    }
}
