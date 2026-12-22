package ca.technomagniaque.agentbus.provisionnement

import ca.technomagniaque.agentbus.federation.AncreOrganisation
import ca.technomagniaque.agentbus.federation.ConfigurationFederation
import ca.technomagniaque.agentbus.federation.FederationIllisibleException
import ca.technomagniaque.agentbus.federation.GouvernanceZone
import ca.technomagniaque.agentbus.federation.NiveauCriticite
import ca.technomagniaque.agentbus.federation.PasserelleEndpoint
import ca.technomagniaque.agentbus.federation.ZoneConfiguration
import ca.technomagniaque.agentbus.mqtt.Endpoint
import ca.technomagniaque.agentbus.mqtt.EndpointSelector
import java.time.Clock

/** Résumé en français simple (sans jargon) montré à l'utilisateur avant d'appuyer sur « Activer ». */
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
 * Orchestrateur « 1 clic, zéro `adb`, zéro jargon » : à partir d'une [InvitationProxy],
 * inscrit automatiquement les clés matérielles + certificats, configure le proxy mTLS
 * (double pile IPv4 + IPv6, TLS 1.3 post-quantique) et enregistre la zone + son organisation
 * dans la fédération (en **refus par défaut** vers les autres zones).
 */
class AssistantConfigurationSimple(
    private val provisionnement: ProvisionnementManager,
    private val enregistrerEndpoint: (Endpoint) -> Unit,
    private val chargerFederation: () -> ConfigurationFederation?,
    private val enregistrerFederation: (ConfigurationFederation) -> Unit,
    private val clock: Clock = Clock.systemUTC(),
) {
    fun rejoindreAvecInvitation(invitation: InvitationProxy): ResultatConfigurationSimple {
        val now = clock.instant()
        if (invitation.estExpiree(now)) {
            return ResultatConfigurationSimple.EchecSimple(
                messageHumain = "Ce lien d'invitation a expiré. Demandez un nouveau QR code ou lien à l'administrateur de la zone.",
                detailTechnique = "invitation expirée (${invitation.expire})",
            )
        }

        val etat = provisionnement.inscrireAvecQr(invitation.versQrInscription())
        if (etat.phase != PhaseProvisionnement.INSCRIT) {
            return ResultatConfigurationSimple.EchecSimple(
                messageHumain = "Impossible d'activer cet appareil pour « ${invitation.nomZone} ». Vérifiez votre connexion ou demandez un nouveau code.",
                detailTechnique = etat.derniereErreur ?: etat.message,
            )
        }

        val endpoint = EndpointSelector.uniqueEndpoint(invitation.proxyHost, invitation.proxyPort)

        val nouvelleOrg = AncreOrganisation(
            organisationId = invitation.organisationId,
            nom = invitation.nomOrganisation,
            caSha256 = invitation.caSha256,
        )
        val passerelle = PasserelleEndpoint(
            passerelleId = "gw-${invitation.zoneId}-${invitation.cheminLien.name.lowercase()}",
            endpoint = endpoint,
            chemin = invitation.cheminLien,
            organisationId = invitation.organisationId,
            priorite = 1,
        )
        val nouvelleZone = ZoneConfiguration(
            zoneId = invitation.zoneId,
            nom = invitation.nomZone,
            organisations = listOf(invitation.organisationId),
            gouvernance = GouvernanceZone.ORGANISATION_UNIQUE,
            criticite = invitation.criticite,
            coordinateurHost = invitation.coordinateurHost,
            passerelles = listOf(passerelle),
        )

        val miseAJour = try {
            val existante = chargerFederation()
            if (existante == null) {
                ConfigurationFederation(
                    zoneLocale = invitation.zoneId,
                    organisations = listOf(nouvelleOrg),
                    zones = listOf(nouvelleZone),
                    regles = emptyList(),
                )
            } else {
                existante.ajouterZone(nouvelleZone, nouvelleOrg)
            }
        } catch (e: FederationIllisibleException) {
            return ResultatConfigurationSimple.EchecSimple(
                messageHumain = "La configuration de fédération locale est illisible et a été conservée telle quelle. Aucune modification n'a été effectuée.",
                detailTechnique = e.message ?: "fédération illisible",
            )
        } catch (e: IllegalArgumentException) {
            return ResultatConfigurationSimple.EchecSimple(
                messageHumain = "Impossible d'ajouter « ${invitation.nomZone} » : cette zone ou son organisation existe déjà avec des informations différentes. Aucune configuration n'a été modifiée.",
                detailTechnique = e.message ?: "conflit de fédération",
            )
        }
        enregistrerEndpoint(endpoint)
        enregistrerFederation(miseAJour)

        return ResultatConfigurationSimple.ConnectePret(
            nomZone = invitation.nomZone,
            pointAcces = endpoint.label,
            messageHumain = "Appareil activé et sécurisé pour « ${invitation.nomZone} » (${invitation.nomOrganisation}). Les certificats se renouvelleront automatiquement.",
        )
    }

    companion object {
        fun preparerApercuHumain(invitation: InvitationProxy): ApercuInvitationHumain {
            val lien = if (invitation.cheminLien == ca.technomagniaque.agentbus.federation.CheminLien.VPN) "via VPN" else "via Internet sécurisé"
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
