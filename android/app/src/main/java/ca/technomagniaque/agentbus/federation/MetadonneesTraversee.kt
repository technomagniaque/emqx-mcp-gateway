package ca.technomagniaque.agentbus.federation

import java.math.BigInteger

/** Attestation d'un saut de passerelle dans le chemin inter-zones d'un message. */
data class SautPasserelle(
    val zone: String,
    val passerelle: String,
    val organisation: String,
    val horodatage: String? = null,
    val attestationPresente: Boolean = false,
) {
    init {
        IdentifiantsFederation.validerSlug(zone, "zone")
        IdentifiantsFederation.validerSlug(passerelle, "passerelle")
        IdentifiantsFederation.validerSlug(organisation, "organisation")
    }

    fun toMap(): Map<String, Any?> = linkedMapOf(
        "zone" to zone,
        "passerelle" to passerelle,
        "organisation" to organisation,
        "horodatage" to horodatage,
        "attestation_presente" to attestationPresente,
    )
}

/**
 * Trace de fédération portée par un message : permet à l'agent (et à l'utilisateur) de savoir
 * immédiatement si un message vient d'une autre zone ou en traverse une, avec prévention des
 * boucles et plafond de sauts. La signature d'origine est toujours distincte des attestations
 * de passage des passerelles.
 */
data class TraceZone(
    val zoneOrigine: String,
    val zoneDestination: String,
    val chemin: List<SautPasserelle> = emptyList(),
    val maxSauts: Int = MAX_SAUTS_DEFAUT,
    val signatureOrigineConservee: Boolean = false,
) {
    init {
        IdentifiantsFederation.validerSlug(zoneOrigine, "zoneOrigine")
        IdentifiantsFederation.validerSlug(zoneDestination, "zoneDestination")
        require(maxSauts in 1..MAX_SAUTS_ABSOLU) { "maxSauts hors bornes (1..$MAX_SAUTS_ABSOLU) : $maxSauts" }
    }

    val interZone: Boolean get() = zoneOrigine != zoneDestination || chemin.isNotEmpty()

    /**
     * Vérifie qu'ajouter un passage vers [prochaineZone] via [prochainePasserelle] ne crée ni boucle
     * ni dépassement du nombre maximal de sauts. Retourne `null` si OK, sinon la raison du refus.
     */
    fun verifierCheminPourDestination(prochaineZone: String, prochainePasserelle: String): String? {
        if (chemin.size >= maxSauts) {
            return "limite de sauts atteinte (${chemin.size}/$maxSauts)"
        }
        val zonesVisitees = buildSet {
            add(zoneOrigine)
            chemin.forEach { add(it.zone) }
        }
        if (prochaineZone in zonesVisitees) {
            return "boucle détectée : zone '$prochaineZone' déjà traversée"
        }
        if (chemin.any { it.passerelle == prochainePasserelle }) {
            return "boucle détectée : passerelle '$prochainePasserelle' déjà traversée"
        }
        return null
    }

    fun resumeCourt(): String {
        val base = if (interZone) "inter-zone $zoneOrigine -> $zoneDestination" else "zone $zoneOrigine"
        val sauts = if (chemin.isEmpty()) "" else ", ${chemin.size} saut(s)"
        val sig = if (signatureOrigineConservee) ", sig. origine" else ""
        return "[$base$sauts$sig]"
    }

    fun toMap(): Map<String, Any?> = linkedMapOf(
        "zone_origine" to zoneOrigine,
        "zone_destination" to zoneDestination,
        "chemin" to chemin.map { it.toMap() },
        "max_sauts" to maxSauts,
        "signature_origine_conservee" to signatureOrigineConservee,
    )

    companion object {
        const val MAX_SAUTS_DEFAUT = 8
        const val MAX_SAUTS_ABSOLU = 16

        /** Extrait la trace de fédération depuis `data.federation` d'un message entrant (`null` si absente ou invalide). */
        fun extraireDepuisData(data: Any?): TraceZone? {
            val map = data as? Map<*, *> ?: return null
            val fed = map["federation"] as? Map<*, *> ?: return null
            return try {
                val origine = (fed["zone_origine"] as? String)?.trim() ?: return null
                val dest = (fed["zone_destination"] as? String)?.trim() ?: return null
                val maxSauts = when (val m = fed["max_sauts"]) {
                    is BigInteger -> m.intValueExact()
                    is Number -> m.toInt()
                    else -> MAX_SAUTS_DEFAUT
                }
                val cheminRaw = (fed["chemin"] as? List<*>) ?: emptyList<Any?>()
                val chemin = cheminRaw.mapNotNull { item ->
                    val hop = item as? Map<*, *> ?: return@mapNotNull null
                    SautPasserelle(
                        zone = (hop["zone"] as? String)?.trim() ?: return@mapNotNull null,
                        passerelle = (hop["passerelle"] as? String)?.trim() ?: return@mapNotNull null,
                        organisation = (hop["organisation"] as? String)?.trim() ?: return@mapNotNull null,
                        horodatage = hop["horodatage"] as? String,
                        attestationPresente = (hop["attestation_presente"] as? Boolean) ?: false,
                    )
                }
                TraceZone(
                    zoneOrigine = origine,
                    zoneDestination = dest,
                    chemin = chemin,
                    maxSauts = maxSauts,
                    signatureOrigineConservee = (fed["signature_origine_conservee"] as? Boolean) ?: false,
                )
            } catch (_: Exception) {
                null
            }
        }
    }
}

/** Verdict structuré de la politique de fédération avant toute traversée inter-zones. */
sealed class DecisionTraversee {
    data class Autorisee(
        val zoneOrigine: ZoneConfiguration,
        val zoneDestination: ZoneConfiguration,
        val estInterZone: Boolean,
        val avertissementCriticite: String? = null,
    ) : DecisionTraversee()

    data class Refusee(val raison: String) : DecisionTraversee()
}

/**
 * Évaluateur de droits inter-zones :
 * - tout est refusé par défaut ;
 * - exige l'accord des deux côtés (et de toutes les organisations gestionnaires en gouvernance conjointe) ;
 * - bloque toute traversée si une organisation impliquée est révoquée ;
 * - vérifie l'absence de boucle et la limite de sauts si une [TraceZone] est fournie.
 */
class PolitiqueFederation(private val config: ConfigurationFederation) {

    fun evaluerTraversee(
        zoneOrigineId: String,
        zoneDestinationId: String,
        estOrdre: Boolean,
        sujet: String? = null,
        traceActuelle: TraceZone? = null,
        prochainePasserelle: String? = null,
    ): DecisionTraversee {
        val origine = config.zone(zoneOrigineId)
            ?: return DecisionTraversee.Refusee("zone d'origine inconnue : '$zoneOrigineId'")
        val destination = config.zone(zoneDestinationId)
            ?: return DecisionTraversee.Refusee("zone de destination inconnue : '$zoneDestinationId'")

        verifierOrganisationsNonRevoquees(origine)?.let { return DecisionTraversee.Refusee(it) }
        verifierOrganisationsNonRevoquees(destination)?.let { return DecisionTraversee.Refusee(it) }

        val avertissement = when (destination.criticite) {
            NiveauCriticite.PRODUCTION_CRITIQUE -> "ZONE PRODUCTION CRITIQUE (${destination.nom}) : droits gérés par ${destination.organisations.joinToString(", ")}"
            NiveauCriticite.CRITIQUE -> "ZONE CRITIQUE (${destination.nom})"
            NiveauCriticite.STANDARD -> null
        }

        if (origine.zoneId == destination.zoneId) {
            return DecisionTraversee.Autorisee(origine, destination, estInterZone = false, avertissementCriticite = avertissement)
        }

        if (traceActuelle != null && prochainePasserelle != null) {
            traceActuelle.verifierCheminPourDestination(destination.zoneId, prochainePasserelle)?.let {
                return DecisionTraversee.Refusee(it)
            }
        }

        val regle = config.regles.firstOrNull {
            it.zoneOrigine == origine.zoneId && it.zoneDestination == destination.zoneId
        } ?: return DecisionTraversee.Refusee(
            "aucune règle de traversée '${origine.zoneId} -> ${destination.zoneId}' (refus par défaut)"
        )

        if (estOrdre && !regle.autoriserOrdres) {
            return DecisionTraversee.Refusee("ordres interdits pour '${origine.zoneId} -> ${destination.zoneId}'")
        }
        if (!estOrdre && !regle.autoriserDonnees) {
            return DecisionTraversee.Refusee("données interdites pour '${origine.zoneId} -> ${destination.zoneId}'")
        }
        if (!regle.sujetCorrespond(sujet)) {
            return DecisionTraversee.Refusee("sujet '${sujet.orEmpty()}' non autorisé pour '${origine.zoneId} -> ${destination.zoneId}'")
        }

        verifierApprobations(origine, regle.approbationsOrigine, "sortie")?.let { return DecisionTraversee.Refusee(it) }
        verifierApprobations(destination, regle.approbationsDestination, "entrée")?.let { return DecisionTraversee.Refusee(it) }

        return DecisionTraversee.Autorisee(origine, destination, estInterZone = true, avertissementCriticite = avertissement)
    }

    private fun verifierOrganisationsNonRevoquees(zone: ZoneConfiguration): String? {
        for (orgId in zone.organisations) {
            val ancre = config.organisation(orgId)
                ?: return "ancre d'organisation absente pour '$orgId'"
            if (ancre.revoquee) {
                return "confiance révoquée pour l'organisation '${ancre.organisationId}' (zone '${zone.zoneId}')"
            }
        }
        return null
    }

    private fun verifierApprobations(zone: ZoneConfiguration, approbations: Set<String>, sens: String): String? {
        val requises = zone.organisations.toSet()
        val manquantes = requises - approbations
        if (manquantes.isEmpty()) return null
        val detail = if (zone.gouvernance == GouvernanceZone.CONJOINTE) "accord conjoint requis" else "accord d'organisation requis"
        return "$detail ($sens zone '${zone.zoneId}') : approbation manquante de ${manquantes.sorted().joinToString(", ")}"
    }
}
