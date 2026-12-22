package ca.technomagniaque.agentbus.provisionnement

import ca.technomagniaque.agentbus.crypto.KeyAliases
import ca.technomagniaque.agentbus.federation.AccesPasserelle
import ca.technomagniaque.agentbus.federation.CheminLien
import ca.technomagniaque.agentbus.federation.MaZone
import ca.technomagniaque.agentbus.federation.NiveauCriticite
import ca.technomagniaque.agentbus.federation.RattachementGroupe
import ca.technomagniaque.agentbus.federation.TypeClientZone
import ca.technomagniaque.agentbus.federation.TypeControleur
import ca.technomagniaque.agentbus.federation.ZoneDejaJointeException
import ca.technomagniaque.agentbus.federation.ZoneIllisibleException
import java.time.Clock

/** Résumé en français simple montré à l'utilisateur avant d'appuyer sur « Rejoindre ». */
data class ApercuInvitationHumain(
    val titre: String,
    val resume: String,
    val avertissement: String?,
)

sealed class ResultatConfigurationSimple {
    data class ConnectePret(
        val nomZone: String,
        val pointAcces: String,
        val messageHumain: String,
    ) : ResultatConfigurationSimple()

    data class EchecSimple(
        val messageHumain: String,
        val detailTechnique: String,
    ) : ResultatConfigurationSimple()
}

/**
 * Orchestrateur neutre d'inscription dans l'unique zone du propriétaire ([MaZone]) :
 * - refuse toute seconde invitation tant qu'une zone est déjà jointe (A6) ;
 * - refuse sans rien modifier si la configuration existante est illisible (A13) ;
 * - enregistre identité, AC, points d'accès et rattachement contrôleur/groupe reçus à l'inscription (A5).
 */
class AssistantConfigurationSimple(
    private val provisionnement: ProvisionnementManager,
    private val identiteMachine: String,
    private val verifierAjoutZone: () -> Unit,
    private val enregistrerNouvelleZone: (MaZone) -> Unit,
    private val clock: Clock = Clock.systemUTC(),
) {
    fun rejoindreAvecInvitation(
        invitation: InvitationProxy,
        groupe: RattachementGroupe = RattachementGroupe(
            groupeId = "principal",
            typeControleur = TypeControleur.PRINCIPAL,
            controleurAdresse = "controleur@${invitation.coordinateurHost ?: "coord-${invitation.zoneId}"}",
        ),
    ): ResultatConfigurationSimple {
        val now = clock.instant()
        if (invitation.estExpiree(now)) {
            return ResultatConfigurationSimple.EchecSimple(
                messageHumain = "Ce lien d'invitation a expiré. Demandez un nouveau QR code ou lien à l'administrateur de la zone.",
                detailTechnique = "invitation expirée (${invitation.expire})",
            )
        }

        try {
            verifierAjoutZone()
        } catch (e: ZoneDejaJointeException) {
            return ResultatConfigurationSimple.EchecSimple(
                messageHumain = e.message ?: "Une zone est déjà configurée sur ce téléphone. Quittez-la d'abord pour en rejoindre une autre.",
                detailTechnique = e.message ?: "zone déjà jointe",
            )
        } catch (e: ZoneIllisibleException) {
            return ResultatConfigurationSimple.EchecSimple(
                messageHumain = "La configuration de zone locale est illisible et a été conservée telle quelle. Aucune modification n'a été effectuée.",
                detailTechnique = e.message ?: "zone illisible",
            )
        }

        val etat = provisionnement.inscrireAvecQr(invitation.versQrInscription())
        val caPem = etat.caPem
        if (etat.phase != PhaseProvisionnement.INSCRIT || caPem == null) {
            return ResultatConfigurationSimple.EchecSimple(
                messageHumain = "Impossible d'activer cet appareil pour « ${invitation.nomZone} ». Vérifiez votre connexion ou demandez un nouveau code.",
                detailTechnique = etat.derniereErreur ?: etat.message,
            )
        }

        val acces = AccesPasserelle(
            host = invitation.proxyHost,
            port = invitation.proxyPort,
            chemin = invitation.cheminLien,
            priorite = 1,
        )
        val zone = MaZone(
            zoneId = invitation.zoneId,
            nomZone = invitation.nomZone,
            organisationId = invitation.organisationId,
            nomOrganisation = invitation.nomOrganisation,
            caPem = caPem,
            caSha256 = invitation.caSha256,
            identiteMachine = identiteMachine,
            typeClient = TypeClientZone.TELEPHONE,
            groupe = groupe,
            criticite = invitation.criticite,
            acces = listOf(acces),
            aliasCleTls = KeyAliases.tlsAlias(identiteMachine),
            aliasCleOrdres = KeyAliases.ordresAlias(identiteMachine, 1),
            inscritLe = now.toString(),
        )

        try {
            enregistrerNouvelleZone(zone)
        } catch (e: Exception) {
            return ResultatConfigurationSimple.EchecSimple(
                messageHumain = e.message ?: "Impossible d'enregistrer la zone.",
                detailTechnique = e.message ?: "erreur d'enregistrement",
            )
        }

        return ResultatConfigurationSimple.ConnectePret(
            nomZone = invitation.nomZone,
            pointAcces = acces.endpoint.label,
            messageHumain = "Appareil activé et sécurisé pour « ${invitation.nomZone} » (${invitation.nomOrganisation}). Les certificats se renouvelleront automatiquement.",
        )
    }

    companion object {
        fun preparerApercuHumain(invitation: InvitationProxy): ApercuInvitationHumain {
            val lien = if (invitation.cheminLien == CheminLien.VPN) "via VPN" else "via Internet sécurisé"
            val avertissement = when (invitation.criticite) {
                NiveauCriticite.PRODUCTION_CRITIQUE ->
                    "Non vérifié : ce lien annonce une zone de PRODUCTION (« ${invitation.nomOrganisation} »). Ce niveau devra être confirmé par la passerelle après preuve ; aucun accès inter-zone n'est ouvert sans accord explicite."
                NiveauCriticite.CRITIQUE ->
                    "Non vérifié : ce lien annonce une zone CRITIQUE (« ${invitation.nomOrganisation} »). Ce niveau devra être confirmé par la passerelle après preuve."
                NiveauCriticite.STANDARD ->
                    "Non vérifié : ce lien annonce une zone STANDARD. Une zone critique pourrait être présentée comme standard avant confirmation par la passerelle après preuve."
            }
            return ApercuInvitationHumain(
                titre = "Aperçu du lien (non vérifié) — « ${invitation.nomZone} »",
                resume = buildString {
                    append("Informations annoncées par le lien (non vérifiées tant que la passerelle n'a pas répondu avec preuve) :")
                    append("\nZone annoncée : ").append(invitation.nomZone)
                    append("\nOrganisation annoncée : ").append(invitation.nomOrganisation)
                    append("\nCriticité annoncée par le lien (non vérifiée) : ").append(invitation.criticite.name)
                    append("\nProxy MQTT annoncé : ").append(invitation.proxyHost).append(':').append(invitation.proxyPort).append(" (").append(lien).append(')')
                    append("\nExpiration annoncée : ").append(invitation.expire)
                },
                avertissement = avertissement,
            )
        }
    }
}
