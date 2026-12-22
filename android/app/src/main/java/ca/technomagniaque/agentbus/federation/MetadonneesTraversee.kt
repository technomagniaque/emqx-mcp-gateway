package ca.technomagniaque.agentbus.federation

import java.math.BigInteger

/** Saut de passerelle déclaré dans le chemin inter-zones d'un message (aucun booléen d'attestation fourni par l'expéditeur). */
data class SautPasserelle(
    val zone: String,
    val passerelle: String,
    val organisation: String,
    val horodatage: String? = null,
) {
    init {
        IdentifiantsZone.validerSlug(zone, "zone")
        IdentifiantsZone.validerSlug(passerelle, "passerelle")
        IdentifiantsZone.validerSlug(organisation, "organisation")
    }

    fun toMap(): Map<String, Any?> = linkedMapOf(
        "zone" to zone,
        "passerelle" to passerelle,
        "organisation" to organisation,
        "horodatage" to horodatage,
    )
}

/**
 * Résultat d'analyse de `data.federation` d'un message entrant :
 * - `null` uniquement quand aucune clé `federation` n'est présente (message local) ;
 * - [NonVerifiee] dès qu'une clé `federation` est présente mais mal formée (jamais affichée comme locale) ;
 * - [Trace] quand la syntaxe est valide (la provenance reste non vérifiée tant que l'application n'a pas vérifié l'enveloppe).
 */
sealed class ProvenanceZone {
    abstract fun resumeCourt(): String

    data class Trace(val trace: TraceZone) : ProvenanceZone() {
        override fun resumeCourt(): String = trace.resumeCourt()
    }

    data class NonVerifiee(val raison: String) : ProvenanceZone() {
        override fun resumeCourt(): String = "[provenance non vérifiée : $raison]"
    }
}

/**
 * Trace de fédération portée par un message entrant : informe l'utilisateur et l'assistant de la
 * traversée déclarée (prévention des boucles et plafond de sauts). Les droits et refus sont gérés
 * exclusivement par la passerelle.
 */
data class TraceZone(
    val zoneOrigine: String,
    val zoneDestination: String,
    val chemin: List<SautPasserelle> = emptyList(),
    val maxSauts: Int = MAX_SAUTS_DEFAUT,
    val provenanceVerifiee: Boolean = false,
) {
    init {
        IdentifiantsZone.validerSlug(zoneOrigine, "zoneOrigine")
        IdentifiantsZone.validerSlug(zoneDestination, "zoneDestination")
        require(maxSauts in 1..MAX_SAUTS_ABSOLU) { "maxSauts hors bornes (1..$MAX_SAUTS_ABSOLU) : $maxSauts" }
    }

    val interZone: Boolean get() = zoneOrigine != zoneDestination || chemin.isNotEmpty()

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
        val etat = if (provenanceVerifiee) "" else ", provenance non vérifiée"
        return "[$base$sauts$etat]"
    }

    fun toMap(): Map<String, Any?> = linkedMapOf(
        "zone_origine" to zoneOrigine,
        "zone_destination" to zoneDestination,
        "chemin" to chemin.map { it.toMap() },
        "max_sauts" to maxSauts,
    )

    companion object {
        const val MAX_SAUTS_DEFAUT = 8
        const val MAX_SAUTS_ABSOLU = 16

        fun extraireProvenance(data: Any?): ProvenanceZone? {
            val map = data as? Map<*, *> ?: return null
            if (!map.containsKey("federation")) return null
            val fed = map["federation"] as? Map<*, *>
                ?: return ProvenanceZone.NonVerifiee("trace federation mal formée")
            return try {
                val origine = (fed["zone_origine"] as? String)?.trim()?.takeIf { it.isNotEmpty() }
                    ?: return ProvenanceZone.NonVerifiee("zone_origine absente ou invalide")
                val dest = (fed["zone_destination"] as? String)?.trim()?.takeIf { it.isNotEmpty() }
                    ?: return ProvenanceZone.NonVerifiee("zone_destination absente ou invalide")
                val maxSauts = if (!fed.containsKey("max_sauts")) {
                    MAX_SAUTS_DEFAUT
                } else {
                    when (val m = fed["max_sauts"]) {
                        is BigInteger -> m.intValueExact()
                        is Int -> m
                        is Long -> Math.toIntExact(m)
                        is Short -> m.toInt()
                        is Byte -> m.toInt()
                        else -> return ProvenanceZone.NonVerifiee("max_sauts invalide")
                    }
                }
                val chemin = if (!fed.containsKey("chemin")) {
                    emptyList()
                } else {
                    val cheminRaw = fed["chemin"] as? List<*>
                        ?: return ProvenanceZone.NonVerifiee("chemin invalide")
                    cheminRaw.map { item ->
                        val hop = item as? Map<*, *>
                            ?: return ProvenanceZone.NonVerifiee("saut invalide dans chemin")
                        val horo = if (!hop.containsKey("horodatage") || hop["horodatage"] == null) {
                            null
                        } else {
                            hop["horodatage"] as? String
                                ?: return ProvenanceZone.NonVerifiee("horodatage de saut invalide")
                        }
                        SautPasserelle(
                            zone = (hop["zone"] as? String)?.trim()?.takeIf { it.isNotEmpty() }
                                ?: return ProvenanceZone.NonVerifiee("zone de saut invalide"),
                            passerelle = (hop["passerelle"] as? String)?.trim()?.takeIf { it.isNotEmpty() }
                                ?: return ProvenanceZone.NonVerifiee("passerelle de saut invalide"),
                            organisation = (hop["organisation"] as? String)?.trim()?.takeIf { it.isNotEmpty() }
                                ?: return ProvenanceZone.NonVerifiee("organisation de saut invalide"),
                            horodatage = horo,
                        )
                    }
                }
                ProvenanceZone.Trace(
                    TraceZone(
                        zoneOrigine = origine,
                        zoneDestination = dest,
                        chemin = chemin,
                        maxSauts = maxSauts,
                        provenanceVerifiee = false,
                    )
                )
            } catch (_: Exception) {
                ProvenanceZone.NonVerifiee("trace federation invalide")
            }
        }

        fun extraireDepuisData(data: Any?): TraceZone? =
            (extraireProvenance(data) as? ProvenanceZone.Trace)?.trace
    }
}
