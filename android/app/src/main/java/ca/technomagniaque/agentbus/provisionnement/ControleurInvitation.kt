package ca.technomagniaque.agentbus.provisionnement

import ca.technomagniaque.agentbus.federation.MaZone
import ca.technomagniaque.agentbus.federation.NiveauCriticite
import java.security.MessageDigest

/** Résumé humain affiché seulement après vérification complète de l'étape 1 (`/v1/invitation/ouvrir`). */
data class ApercuInvitationHumain(
    val titre: String,
    val resume: String,
    val avertissement: String?,
)

sealed class ResultatOuvertureControleur {
    data class ApercuPret(val apercu: ApercuInvitationHumain, val ouverte: InvitationOuverte) : ResultatOuvertureControleur()
    data object DejaTraitee : ResultatOuvertureControleur()
    data class Refusee(val explication: ExplicationErreurInscription, val detailTechnique: String) : ResultatOuvertureControleur()
}

sealed class ResultatRejoindreControleur {
    data class Inscrit(val zone: MaZone, val messageHumain: String) : ResultatRejoindreControleur()
    data class Echec(val explication: ExplicationErreurInscription, val detailTechnique: String) : ResultatRejoindreControleur()
    data class AucuneInvitation(val message: String) : ResultatRejoindreControleur()
}

/**
 * Contrôleur UI d'ouverture et d'inscription (lots 4a / 4b — A1, A3, A4, A12, A15, A23, A24) :
 * - analyser un lien `https://<site>/join#d=…` ou une saisie manuelle appelle uniquement
 *   `client.ouvrir(...)` (preuve serveur, nonce, empreinte `a`, AC TLS) puis affiche le résumé ;
 * - aucune écriture locale ni démarrage de service avant l'appui sur « Rejoindre » et la réussite
 *   de `client.inscrire(...)` ;
 * - seule la recréation sur rotation (`estRecreation = true`) déduplique la même entrée sans jamais
 *   sauvegarder le code secret dans l'état d'instance.
 */
class ControleurInvitation(
    private val client: ClientInscription,
) {
    private var invitationEnAttente: InvitationOuverte? = null
    private var apercuCourant: ApercuInvitationHumain? = null
    private var derniereEmpreinteIntent: String? = null

    fun aInvitationEnAttente(): Boolean = invitationEnAttente != null

    fun apercuEnAttente(): ApercuInvitationHumain? = apercuCourant

    fun ouvrirDepuisIntent(entree: String, estRecreation: Boolean = false): ResultatOuvertureControleur {
        val empreinte = sha256Hex(entree.trim())
        if (estRecreation && empreinte == derniereEmpreinteIntent) {
            return ResultatOuvertureControleur.DejaTraitee
        }
        derniereEmpreinteIntent = empreinte
        return ouvrirLien(entree)
    }

    fun ouvrirLien(entree: String): ResultatOuvertureControleur {
        invitationEnAttente = null
        apercuCourant = null
        val lien = try {
            LienInvitation.analyserEntree(entree)
        } catch (e: Exception) {
            val exp = ErreursInscription.expliquer("requete_invalide", e.message)
            return ResultatOuvertureControleur.Refusee(exp, e.message ?: "lien d'invitation invalide")
        }
        return ouvrirEtPreparerApercu(lien)
    }

    fun ouvrirSaisieManuelle(adresseServeur: String, codeSaisi: String): ResultatOuvertureControleur {
        invitationEnAttente = null
        apercuCourant = null
        val lien = try {
            LienInvitation.depuisSaisieManuelle(adresseServeur, codeSaisi)
        } catch (e: Exception) {
            val exp = ErreursInscription.expliquer("requete_invalide", e.message)
            return ResultatOuvertureControleur.Refusee(exp, e.message ?: "saisie invalide")
        }
        return ouvrirEtPreparerApercu(lien)
    }

    private fun ouvrirEtPreparerApercu(lien: LienInvitation): ResultatOuvertureControleur {
        return when (val r = client.ouvrir(lien)) {
            is ResultatOuverture.Pret -> {
                val inv = r.ouverte
                val criticiteTexte = when (inv.criticite) {
                    NiveauCriticite.STANDARD -> "standard (annoncée par cette zone)"
                    NiveauCriticite.CRITIQUE -> "critique (annoncée par cette zone)"
                    NiveauCriticite.PRODUCTION_CRITIQUE -> "production critique (annoncée par cette zone)"
                }
                val accesPrincipal = inv.acces.minBy { it.priorite }
                val apercu = ApercuInvitationHumain(
                    titre = "Rejoindre « ${inv.nomZone} » (${inv.nomOrganisation})",
                    resume = "Zone : ${inv.zoneId}\n" +
                        "Organisation : ${inv.organisationId}\n" +
                        "Appareil attribué : ${inv.identifiantMachine} (CN ${inv.cnTls})\n" +
                        "Contrôleur : ${inv.controleurAdresse}\n" +
                        "Passerelle : ${accesPrincipal.host}:${accesPrincipal.port}\n" +
                        "Niveau déclaré par la zone : $criticiteTexte",
                    avertissement = if (inv.criticite != NiveauCriticite.STANDARD) {
                        "Cette zone se déclare sensible : n'acceptez que si vous reconnaissez l'administrateur."
                    } else null,
                )
                invitationEnAttente = inv
                apercuCourant = apercu
                ResultatOuvertureControleur.ApercuPret(apercu, inv)
            }
            is ResultatOuverture.Refus -> ResultatOuvertureControleur.Refusee(r.erreur, r.detailTechnique)
        }
    }

    fun confirmerRejoindre(
        nomAppareil: String,
        verifierAvantEcriture: () -> Unit,
        enregistrerZone: (MaZone) -> Unit,
    ): ResultatRejoindreControleur {
        val enAttente = invitationEnAttente ?: return ResultatRejoindreControleur.AucuneInvitation(
            if (apercuCourant != null) MESSAGE_ROUVRIR_APRES_ROTATION
            else "Scannez un QR code ou saisissez d'abord votre adresse et code d'invitation."
        )
        return when (val r = client.inscrire(enAttente, nomAppareil, verifierAvantEcriture, enregistrerZone)) {
            is ResultatInscriptionReseau.Inscrit -> {
                invitationEnAttente = null
                apercuCourant = null
                ResultatRejoindreControleur.Inscrit(
                    zone = r.zone,
                    messageHumain = "Téléphone inscrit dans « ${r.zone.nomZone} » (${r.zone.identiteMachine}).",
                )
            }
            is ResultatInscriptionReseau.Refus -> {
                if (!r.erreur.conserverClesEtReessayer) {
                    // Garde l'invitation ouverte uniquement si l'erreur peut être retentée sur le même défi
                    // tant que le code n'est pas connu ; sinon permet un nouvel essai utilisateur propre.
                }
                ResultatRejoindreControleur.Echec(r.erreur, r.detailTechnique)
            }
        }
    }

    /** État non secret sauvegardé lors d'une rotation d'écran. */
    fun etatASauvegarder(): Map<String, String> = buildMap {
        derniereEmpreinteIntent?.let { put(CLE_DERNIERE_EMPREINTE, it) }
        apercuCourant?.let { apercu ->
            put(CLE_APERCU_TITRE, apercu.titre)
            put(CLE_APERCU_RESUME, apercu.resume)
            apercu.avertissement?.let { put(CLE_APERCU_AVERTISSEMENT, it) }
        }
    }

    fun restaurerEtat(sauvegarde: Map<String, String?>) {
        derniereEmpreinteIntent = sauvegarde[CLE_DERNIERE_EMPREINTE]
        val titre = sauvegarde[CLE_APERCU_TITRE]
        val resume = sauvegarde[CLE_APERCU_RESUME]
        apercuCourant = if (titre != null && resume != null) {
            ApercuInvitationHumain(titre, resume, sauvegarde[CLE_APERCU_AVERTISSEMENT])
        } else null
    }

    private fun sha256Hex(s: String): String =
        MessageDigest.getInstance("SHA-256").digest(s.toByteArray(Charsets.UTF_8))
            .joinToString("") { "%02x".format(it) }

    companion object {
        const val CLE_DERNIERE_EMPREINTE = "invitation.derniere_empreinte"
        const val CLE_APERCU_TITRE = "invitation.apercu.titre"
        const val CLE_APERCU_RESUME = "invitation.apercu.resume"
        const val CLE_APERCU_AVERTISSEMENT = "invitation.apercu.avertissement"
        const val MESSAGE_ROUVRIR_APRES_ROTATION =
            "L'application a été relancée ou l'écran a pivoté. Par sécurité, le secret et la demande " +
                "d'inscription ne sont jamais écrits sur disque : demandez une nouvelle invitation et rouvrez-la."
    }
}
