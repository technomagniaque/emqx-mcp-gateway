package ca.technomagniaque.agentbus.federation

import ca.technomagniaque.agentbus.bus.CanonicalJson
import ca.technomagniaque.agentbus.mqtt.Endpoint
import ca.technomagniaque.agentbus.mqtt.EndpointSelector
import java.math.BigInteger

/** Chemin réseau d'une zone vers une passerelle (WAN sans VPN et/ou VPN). */
enum class CheminLien { WAN_SANS_VPN, VPN }

/** Gouvernance d'une zone : une organisation unique ou gestion conjointe (ex. homelab à deux administrateurs). */
enum class GouvernanceZone { ORGANISATION_UNIQUE, CONJOINTE }

/** Niveau de protection attendu pour la zone (les zones critiques/production exigent un avertissement explicite). */
enum class NiveauCriticite { STANDARD, CRITIQUE, PRODUCTION_CRITIQUE }

/** Identifiants de zone, passerelle et organisation : validés par liste blanche, jamais de liste figée. */
object IdentifiantsFederation {
    private val SLUG_RE = Regex("^[a-z0-9][a-z0-9._-]{0,63}$")
    private val HEX64_RE = Regex("^[0-9a-f]{64}$")

    fun validerSlug(valeur: String, nomChamp: String): String {
        val v = valeur.trim().lowercase()
        require(SLUG_RE.matches(v)) { "$nomChamp invalide : '$valeur' (attendu [a-z0-9][a-z0-9._-]{0,63})" }
        return v
    }

    fun validerCaSha256(valeur: String): String {
        val v = valeur.trim().lowercase()
        require(HEX64_RE.matches(v)) { "empreinte SHA-256 d'AC invalide : attendu 64 caractères hexadécimaux" }
        return v
    }
}

/** Ancre de confiance d'une organisation (propre autorité de certification, confiance explicite et révocable). */
data class AncreOrganisation(
    val organisationId: String,
    val nom: String,
    val caSha256: String,
    val revoquee: Boolean = false,
) {
    init {
        IdentifiantsFederation.validerSlug(organisationId, "organisationId")
        require(nom.isNotBlank()) { "nom d'organisation vide" }
        IdentifiantsFederation.validerCaSha256(caSha256)
    }

    fun toMap(): Map<String, Any?> = linkedMapOf(
        "organisation_id" to organisationId,
        "nom" to nom,
        "ca_sha256" to caSha256.lowercase(),
        "revoquee" to revoquee,
    )
}

/** Passerelle joignable par WAN sans VPN et/ou VPN, toujours en mTLS post-quantique double pile IPv4+IPv6. */
data class PasserelleEndpoint(
    val passerelleId: String,
    val endpoint: Endpoint,
    val chemin: CheminLien,
    val organisationId: String,
    val priorite: Int = 1,
) {
    init {
        IdentifiantsFederation.validerSlug(passerelleId, "passerelleId")
        require(endpoint.mutualTls) { "une passerelle de fédération exige mTLS obligatoire : ${endpoint.label}" }
        IdentifiantsFederation.validerSlug(organisationId, "organisationId")
        require(priorite >= 1) { "priorité de passerelle invalide : $priorite" }
    }

    fun toMap(): Map<String, Any?> = linkedMapOf(
        "passerelle_id" to passerelleId,
        "host" to endpoint.host,
        "port" to endpoint.port,
        "chemin" to chemin.name,
        "organisation_id" to organisationId,
        "priorite" to priorite,
    )
}

/** Configuration d'une zone extensible (aucun nom de zone figé dans le code). */
data class ZoneConfiguration(
    val zoneId: String,
    val nom: String,
    val organisations: List<String>,
    val gouvernance: GouvernanceZone,
    val criticite: NiveauCriticite,
    val coordinateurHost: String? = null,
    val passerelles: List<PasserelleEndpoint>,
) {
    init {
        IdentifiantsFederation.validerSlug(zoneId, "zoneId")
        require(nom.isNotBlank()) { "nom de zone vide pour $zoneId" }
        require(organisations.isNotEmpty()) { "au moins une organisation requise pour la zone $zoneId" }
        organisations.forEach { IdentifiantsFederation.validerSlug(it, "organisationId") }
        require(organisations.distinct().size == organisations.size) { "organisations en double dans la zone $zoneId" }
        if (gouvernance == GouvernanceZone.CONJOINTE) {
            require(organisations.size >= 2) { "la gouvernance conjointe de $zoneId exige au moins 2 organisations" }
        }
        if (coordinateurHost != null) {
            IdentifiantsFederation.validerSlug(coordinateurHost, "coordinateurHost")
        }
        require(passerelles.isNotEmpty()) { "au moins une passerelle requise pour la zone $zoneId" }
    }

    fun passerellesOrdonnees(): List<PasserelleEndpoint> = passerelles.sortedBy { it.priorite }

    fun toMap(): Map<String, Any?> = linkedMapOf(
        "zone_id" to zoneId,
        "nom" to nom,
        "organisations" to organisations,
        "gouvernance" to gouvernance.name,
        "criticite" to criticite.name,
        "coordinateur_host" to coordinateurHost,
        "passerelles" to passerelles.map { it.toMap() },
    )
}

/**
 * Règle de traversée pour un couple orienté `(zoneOrigine -> zoneDestination)`.
 * Tout est refusé par défaut ; une traversée exige l'accord des deux côtés (et de toutes les
 * organisations d'une zone en gouvernance conjointe).
 */
data class RegleTraversee(
    val zoneOrigine: String,
    val zoneDestination: String,
    val autoriserDonnees: Boolean = false,
    val autoriserOrdres: Boolean = false,
    val approbationsOrigine: Set<String> = emptySet(),
    val approbationsDestination: Set<String> = emptySet(),
    val sujetsAutorises: Set<String> = emptySet(),
) {
    init {
        IdentifiantsFederation.validerSlug(zoneOrigine, "zoneOrigine")
        IdentifiantsFederation.validerSlug(zoneDestination, "zoneDestination")
        approbationsOrigine.forEach { IdentifiantsFederation.validerSlug(it, "approbationOrigine") }
        approbationsDestination.forEach { IdentifiantsFederation.validerSlug(it, "approbationDestination") }
    }

    fun sujetCorrespond(sujet: String?): Boolean {
        if (sujetsAutorises.isEmpty()) return false
        val s = sujet?.trim().orEmpty()
        if (s.isEmpty()) return false
        return sujetsAutorises.any { motif ->
            when {
                motif == "*" -> true
                motif.endsWith("/*") -> s.startsWith(motif.removeSuffix("*"))
                else -> s == motif
            }
        }
    }

    fun toMap(): Map<String, Any?> = linkedMapOf(
        "zone_origine" to zoneOrigine,
        "zone_destination" to zoneDestination,
        "autoriser_donnees" to autoriserDonnees,
        "autoriser_ordres" to autoriserOrdres,
        "approbations_origine" to approbationsOrigine.sorted(),
        "approbations_destination" to approbationsDestination.sorted(),
        "sujets_autorises" to sujetsAutorises.sorted(),
    )
}

/** Configuration complète d'une fédération de zones, chargée/sérialisée par simple JSON. */
data class ConfigurationFederation(
    val zoneLocale: String,
    val organisations: List<AncreOrganisation>,
    val zones: List<ZoneConfiguration>,
    val regles: List<RegleTraversee> = emptyList(),
) {
    init {
        IdentifiantsFederation.validerSlug(zoneLocale, "zoneLocale")
        require(zones.any { it.zoneId == zoneLocale }) { "zoneLocale '$zoneLocale' absente de la liste des zones" }
        val orgIds = organisations.map { it.organisationId }
        require(orgIds.distinct().size == orgIds.size) { "identifiants d'organisation en double" }
        val zoneIds = zones.map { it.zoneId }
        require(zoneIds.distinct().size == zoneIds.size) { "identifiants de zone en double" }
        val orgSet = orgIds.toSet()
        for (z in zones) {
            for (o in z.organisations) {
                require(o in orgSet) { "zone '${z.zoneId}' référence une organisation inconnue : '$o'" }
            }
            for (gw in z.passerelles) {
                require(gw.organisationId in orgSet) { "passerelle '${gw.passerelleId}' référence une organisation inconnue : '${gw.organisationId}'" }
            }
        }
    }

    fun zone(zoneId: String): ZoneConfiguration? = zones.firstOrNull { it.zoneId == zoneId }

    fun organisation(orgId: String): AncreOrganisation? = organisations.firstOrNull { it.organisationId == orgId }

    /**
     * Ajoute une nouvelle zone (et optionnellement son organisation) sans jamais modifier
     * une zone ou une organisation déjà connue : tout écart est refusé explicitement.
     */
    fun ajouterZone(nouvelleZone: ZoneConfiguration, nouvelleOrganisation: AncreOrganisation? = null): ConfigurationFederation {
        val orgs = if (nouvelleOrganisation != null) {
            val orgExistante = organisation(nouvelleOrganisation.organisationId)
            if (orgExistante != null) {
                val ecartsOrg = buildList {
                    if (!orgExistante.caSha256.equals(nouvelleOrganisation.caSha256, ignoreCase = true)) add("empreinte d'AC")
                    if (orgExistante.revoquee != nouvelleOrganisation.revoquee) add("statut de révocation")
                    if (orgExistante.nom != nouvelleOrganisation.nom) add("nom")
                }
                if (ecartsOrg.isNotEmpty()) {
                    throw IllegalArgumentException(
                        "conflit : l'organisation '${orgExistante.organisationId}' est déjà connue avec des informations différentes (${ecartsOrg.joinToString(", ")}) ; aucune modification effectuée"
                    )
                }
                organisations
            } else {
                organisations + nouvelleOrganisation
            }
        } else {
            organisations
        }

        val zoneExistante = zone(nouvelleZone.zoneId)
        if (zoneExistante != null) {
            val ecartsZone = buildList {
                if (zoneExistante.nom != nouvelleZone.nom) add("nom")
                if (zoneExistante.organisations != nouvelleZone.organisations) add("organisations")
                if (zoneExistante.gouvernance != nouvelleZone.gouvernance) add("gouvernance")
                if (zoneExistante.criticite != nouvelleZone.criticite) add("criticité")
                if (zoneExistante.coordinateurHost != nouvelleZone.coordinateurHost) add("coordinateur")
                if (zoneExistante.passerelles != nouvelleZone.passerelles) add("passerelles")
            }
            if (ecartsZone.isNotEmpty()) {
                throw IllegalArgumentException(
                    "conflit : la zone '${zoneExistante.zoneId}' est déjà connue avec des informations différentes (${ecartsZone.joinToString(", ")}) ; aucune modification effectuée"
                )
            }
            return if (orgs === organisations) this else copy(organisations = orgs)
        }

        return copy(organisations = orgs, zones = zones + nouvelleZone)
    }

    /** Ajoute ou remplace une règle de traversée entre deux zones. */
    fun ajouterRegle(nouvelleRegle: RegleTraversee): ConfigurationFederation = copy(
        regles = regles.filterNot {
            it.zoneOrigine == nouvelleRegle.zoneOrigine && it.zoneDestination == nouvelleRegle.zoneDestination
        } + nouvelleRegle,
    )

    fun toJson(): String = CanonicalJson.compact(
        linkedMapOf(
            "v" to VERSION,
            "zone_locale" to zoneLocale,
            "organisations" to organisations.map { it.toMap() },
            "zones" to zones.map { it.toMap() },
            "regles" to regles.map { it.toMap() },
        )
    )

    companion object {
        const val VERSION = 1
        const val MAX_JSON_BYTES = 64 * 1024

        /** Configuration minimale autonome d'une seule zone locale (aucune autre zone codée en dur). */
        fun localeParDefaut(
            zoneId: String = "apart-lab",
            nomZone: String = "Zone locale",
            organisationId: String = "org-locale",
            nomOrganisation: String = "Organisation locale",
            caSha256: String,
            coordinateurHost: String = "agy-cli",
            brokerEndpoint: Endpoint = EndpointSelector.INTERNET,
        ): ConfigurationFederation = ConfigurationFederation(
            zoneLocale = zoneId,
            organisations = listOf(AncreOrganisation(organisationId, nomOrganisation, caSha256)),
            zones = listOf(
                ZoneConfiguration(
                    zoneId = zoneId,
                    nom = nomZone,
                    organisations = listOf(organisationId),
                    gouvernance = GouvernanceZone.ORGANISATION_UNIQUE,
                    criticite = NiveauCriticite.STANDARD,
                    coordinateurHost = coordinateurHost,
                    passerelles = listOf(
                        PasserelleEndpoint("gw-$zoneId", brokerEndpoint, CheminLien.WAN_SANS_VPN, organisationId, priorite = 1),
                    ),
                ),
            ),
            regles = emptyList(),
        )

        /** Analyse stricte d'une configuration JSON v1 de fédération. */
        fun parse(rawJson: String): ConfigurationFederation {
            require(rawJson.toByteArray(Charsets.UTF_8).size <= MAX_JSON_BYTES) {
                "configuration de fédération trop volumineuse (> $MAX_JSON_BYTES octets)"
            }
            val obj = CanonicalJson.parse(rawJson) as? Map<*, *>
                ?: throw IllegalArgumentException("la configuration de fédération doit être un objet JSON")
            val version = (obj["v"] as? BigInteger)?.intValueExact()
                ?: throw IllegalArgumentException("champ 'v' entier attendu")
            require(version == VERSION) { "version de configuration de fédération non supportée : $version" }
            val zoneLocale = reqString(obj, "zone_locale")
            val orgsRaw = obj["organisations"] as? List<*>
                ?: throw IllegalArgumentException("liste 'organisations' attendue")
            val zonesRaw = obj["zones"] as? List<*>
                ?: throw IllegalArgumentException("liste 'zones' attendue")
            val reglesRaw = (obj["regles"] as? List<*>) ?: emptyList<Any?>()

            val orgs = orgsRaw.map { parseOrganisation(it as? Map<*, *> ?: throw IllegalArgumentException("organisation invalide")) }
            val zones = zonesRaw.map { parseZone(it as? Map<*, *> ?: throw IllegalArgumentException("zone invalide")) }
            val regles = reglesRaw.map { parseRegle(it as? Map<*, *> ?: throw IllegalArgumentException("règle invalide")) }
            return ConfigurationFederation(zoneLocale, orgs, zones, regles)
        }

        private fun parseOrganisation(m: Map<*, *>): AncreOrganisation = AncreOrganisation(
            organisationId = reqString(m, "organisation_id"),
            nom = reqString(m, "nom"),
            caSha256 = reqString(m, "ca_sha256"),
            revoquee = (m["revoquee"] as? Boolean) ?: false,
        )

        private fun parseZone(m: Map<*, *>): ZoneConfiguration {
            val orgs = reqStringList(m, "organisations")
            val gwsRaw = m["passerelles"] as? List<*> ?: throw IllegalArgumentException("liste 'passerelles' attendue")
            val gws = gwsRaw.map { parsePasserelle(it as? Map<*, *> ?: throw IllegalArgumentException("passerelle invalide")) }
            return ZoneConfiguration(
                zoneId = reqString(m, "zone_id"),
                nom = reqString(m, "nom"),
                organisations = orgs,
                gouvernance = GouvernanceZone.valueOf(reqString(m, "gouvernance")),
                criticite = NiveauCriticite.valueOf(reqString(m, "criticite")),
                coordinateurHost = (m["coordinateur_host"] as? String)?.takeIf { it.isNotBlank() },
                passerelles = gws,
            )
        }

        private fun parsePasserelle(m: Map<*, *>): PasserelleEndpoint {
            val host = reqString(m, "host")
            val port = (m["port"] as? BigInteger)?.intValueExact()
                ?: throw IllegalArgumentException("champ 'port' entier attendu")
            val priorite = (m["priorite"] as? BigInteger)?.intValueExact() ?: 1
            return PasserelleEndpoint(
                passerelleId = reqString(m, "passerelle_id"),
                endpoint = EndpointSelector.uniqueEndpoint(host, port),
                chemin = CheminLien.valueOf(reqString(m, "chemin")),
                organisationId = reqString(m, "organisation_id"),
                priorite = priorite,
            )
        }

        private fun parseRegle(m: Map<*, *>): RegleTraversee = RegleTraversee(
            zoneOrigine = reqString(m, "zone_origine"),
            zoneDestination = reqString(m, "zone_destination"),
            autoriserDonnees = (m["autoriser_donnees"] as? Boolean) ?: false,
            autoriserOrdres = (m["autoriser_ordres"] as? Boolean) ?: false,
            approbationsOrigine = optStringSet(m, "approbations_origine"),
            approbationsDestination = optStringSet(m, "approbations_destination"),
            sujetsAutorises = optStringSet(m, "sujets_autorises"),
        )

        private fun reqString(m: Map<*, *>, key: String): String =
            (m[key] as? String)?.trim()?.takeIf { it.isNotEmpty() }
                ?: throw IllegalArgumentException("champ '$key' manquant ou vide")

        private fun reqStringList(m: Map<*, *>, key: String): List<String> =
            (m[key] as? List<*>)?.map { (it as? String)?.trim() ?: throw IllegalArgumentException("élément non textuel dans '$key'") }
                ?: throw IllegalArgumentException("liste '$key' attendue")

        private fun optStringSet(m: Map<*, *>, key: String): Set<String> =
            (m[key] as? List<*>)?.mapNotNull { (it as? String)?.trim()?.takeIf(String::isNotEmpty) }?.toSet() ?: emptySet()
    }
}
