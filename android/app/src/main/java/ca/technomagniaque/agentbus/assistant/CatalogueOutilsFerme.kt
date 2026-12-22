package ca.technomagniaque.agentbus.assistant

import ca.technomagniaque.agentbus.bus.Addressing
import ca.technomagniaque.agentbus.bus.AgentPresence
import ca.technomagniaque.agentbus.bus.BusMessage
import ca.technomagniaque.agentbus.federation.ConfigurationFederation
import ca.technomagniaque.agentbus.federation.DecisionTraversee
import ca.technomagniaque.agentbus.federation.PolitiqueFederation

sealed class ResultatEnvoiQuestion {
    data class Envoye(val id: String) : ResultatEnvoiQuestion()
    data class Echec(val raison: String) : ResultatEnvoiQuestion()
}

/** Pont minimal entre le catalogue fermé d'outils et le client MQTT réel (testable JVM). */
interface PontBusAssistant {
    fun agentsEnLigne(): List<AgentPresence>
    fun derniersMessages(limite: Int): List<BusMessage>
    fun envoyerQuestionDonnee(destinataire: String, question: String, zoneCible: String?): ResultatEnvoiQuestion
    fun appelerSupervisionLecture(outil: String, parametres: Map<String, String>): String
}

/**
 * Demande de confirmation biométrique produite par l'outil d'action : aucun outil IA (ni Gemini Nano,
 * ni l'assistant système via AppFunctions) ne peut signer ni envoyer d'ordre sans l'empreinte/visage
 * de l'utilisateur et la validation du plan (décision du 2026-12-13).
 */
data class DemandeConfirmationBiometrique(
    val destinataire: String,
    val texteExact: String,
    val zoneOrigine: String,
    val zoneCible: String,
    val estInterZone: Boolean,
    val organisationsCible: List<String>,
    val avertissementCriticite: String?,
    val exigePlanPuisSecondeEmpreinte: Boolean = true,
)

sealed class ResultatOutil {
    data class SuccesLecture(val contenu: String) : ResultatOutil()
    data class ConfirmationBiometriqueRequise(val demande: DemandeConfirmationBiometrique) : ResultatOutil()
    data class Refuse(val raison: String) : ResultatOutil()
}

/**
 * Liste strictement fermée d'outils partagée entre l'écran Assistant local (Gemini Nano) et
 * les AppFunctions (assistant Gemini du téléphone via Connected Apps, E6) :
 * - 5 outils de **lecture / donnée** sans empreinte (`lister_agents`, `lister_zones`,
 *   `lire_messages`, `interroger_agent`, `lire_supervision` en liste blanche `*.get`) ;
 * - 1 outil d'**action** (`preparer_ordre_biometrique`) qui ne signe ni n'exécute jamais seul,
 *   valide la politique de fédération et renvoie une [DemandeConfirmationBiometrique].
 */
class CatalogueOutilsFerme(
    private val pont: PontBusAssistant,
    private val configurationFederation: () -> ConfigurationFederation,
) {
    companion object {
        const val OUTIL_LISTER_AGENTS = "lister_agents"
        const val OUTIL_LISTER_ZONES = "lister_zones"
        const val OUTIL_LIRE_MESSAGES = "lire_messages"
        const val OUTIL_INTERROGER_AGENT = "interroger_agent"
        const val OUTIL_LIRE_SUPERVISION = "lire_supervision"
        const val OUTIL_PREPARER_ORDRE = "preparer_ordre_biometrique"

        val NOMS_AUTORISES: Set<String> = setOf(
            OUTIL_LISTER_AGENTS,
            OUTIL_LISTER_ZONES,
            OUTIL_LIRE_MESSAGES,
            OUTIL_INTERROGER_AGENT,
            OUTIL_LIRE_SUPERVISION,
            OUTIL_PREPARER_ORDRE,
        )

        private val OUTIL_LECTURE_MCP_RE = Regex("^[a-z0-9_.-]+\\.get$")
        private const val MAX_LIMITE_MESSAGES = 50
        private const val MAX_LONGUEUR_TEXTE = 4000
    }

    fun executer(nomOutil: String, arguments: Map<String, String>): ResultatOutil {
        val nom = nomOutil.trim()
        if (nom !in NOMS_AUTORISES) {
            return ResultatOutil.Refuse("outil '$nom' absent de la liste fermée autorisée")
        }
        return when (nom) {
            OUTIL_LISTER_AGENTS -> listerAgents(arguments["filtre_hote"])
            OUTIL_LISTER_ZONES -> listerZones()
            OUTIL_LIRE_MESSAGES -> lireMessages(arguments["limite"])
            OUTIL_INTERROGER_AGENT -> interrogerAgent(
                destinataire = arguments["destinataire"].orEmpty(),
                question = arguments["question"].orEmpty(),
                zoneCible = arguments["zone"],
                sujet = arguments["sujet"] ?: "questions/assistant",
            )
            OUTIL_LIRE_SUPERVISION -> lireSupervision(
                outil = arguments["outil"].orEmpty(),
                parametres = arguments.filterKeys { it != "outil" },
            )
            OUTIL_PREPARER_ORDRE -> preparerOrdre(
                destinataire = arguments["destinataire"].orEmpty(),
                texte = arguments["texte"].orEmpty(),
                zoneCible = arguments["zone"],
            )
            else -> ResultatOutil.Refuse("outil non géré : '$nom'")
        }
    }

    private fun listerAgents(filtreHote: String?): ResultatOutil {
        val filtre = filtreHote?.trim()?.lowercase().orEmpty()
        val liste = pont.agentsEnLigne().filter {
            filtre.isEmpty() || it.address.lowercase().contains(filtre)
        }
        if (liste.isEmpty()) return ResultatOutil.SuccesLecture("Aucun agent en ligne.")
        val texte = liste.joinToString("\n") { "${it.address} | ${it.status} | ${it.description}" }
        return ResultatOutil.SuccesLecture(texte)
    }

    private fun listerZones(): ResultatOutil {
        val cfg = configurationFederation()
        val texte = cfg.zones.joinToString("\n") { z ->
            val locale = if (z.zoneId == cfg.zoneLocale) " (locale)" else ""
            val chemins = z.passerelles.map { it.chemin.name }.distinct().joinToString("+")
            "${z.zoneId}$locale | ${z.nom} | ${z.gouvernance} | ${z.criticite} | orgs=${z.organisations.joinToString(",")} | liens=$chemins"
        }
        return ResultatOutil.SuccesLecture(texte)
    }

    private fun lireMessages(limiteRaw: String?): ResultatOutil {
        val limite = (limiteRaw?.trim()?.toIntOrNull() ?: 10).coerceIn(1, MAX_LIMITE_MESSAGES)
        val msgs = pont.derniersMessages(limite)
        if (msgs.isEmpty()) return ResultatOutil.SuccesLecture("Boîte de réception vide.")
        val texte = msgs.joinToString("\n") { m ->
            val zone = m.traceZone?.resumeCourt()?.let { " $it" } ?: ""
            val sig = if (m.signed) " [signé]" else ""
            "${m.receivedAt} de ${m.from}$sig$zone : ${m.text}"
        }
        return ResultatOutil.SuccesLecture(texte)
    }

    private fun interrogerAgent(destinataire: String, question: String, zoneCible: String?, sujet: String): ResultatOutil {
        val dest = destinataire.trim()
        val q = question.trim()
        if (dest.isEmpty() || q.isEmpty()) return ResultatOutil.Refuse("destinataire et question obligatoires")
        if (q.length > MAX_LONGUEUR_TEXTE) return ResultatOutil.Refuse("question trop longue (> $MAX_LONGUEUR_TEXTE caractères)")
        try {
            Addressing.parseAddress(dest)
        } catch (e: IllegalArgumentException) {
            return ResultatOutil.Refuse("adresse invalide : ${e.message}")
        }
        val cfg = configurationFederation()
        val cibleZone = zoneCible?.trim()?.takeIf { it.isNotEmpty() } ?: cfg.zoneLocale
        when (val d = PolitiqueFederation(cfg).evaluerTraversee(cfg.zoneLocale, cibleZone, estOrdre = false, sujet = sujet)) {
            is DecisionTraversee.Refusee -> return ResultatOutil.Refuse("traversée refusée : ${d.raison}")
            is DecisionTraversee.Autorisee -> Unit
        }
        return when (val r = pont.envoyerQuestionDonnee(dest, q, cibleZone)) {
            is ResultatEnvoiQuestion.Envoye -> ResultatOutil.SuccesLecture("Question envoyée en donnée (id=${r.id}) vers $dest (zone $cibleZone).")
            is ResultatEnvoiQuestion.Echec -> ResultatOutil.Refuse("envoi impossible : ${r.raison}")
        }
    }

    private fun lireSupervision(outil: String, parametres: Map<String, String>): ResultatOutil {
        val nom = outil.trim().lowercase()
        if (!OUTIL_LECTURE_MCP_RE.matches(nom)) {
            return ResultatOutil.Refuse("seuls les outils de supervision en lecture seule (*.get) sont autorisés : '$outil'")
        }
        return ResultatOutil.SuccesLecture(pont.appelerSupervisionLecture(nom, parametres))
    }

    private fun preparerOrdre(destinataire: String, texte: String, zoneCible: String?): ResultatOutil {
        val dest = destinataire.trim()
        val body = texte.trim()
        if (dest.isEmpty() || body.isEmpty()) return ResultatOutil.Refuse("destinataire et texte d'ordre obligatoires")
        if (body.length > MAX_LONGUEUR_TEXTE) return ResultatOutil.Refuse("ordre trop long (> $MAX_LONGUEUR_TEXTE caractères)")

        val adresse = try {
            Addressing.parseAddress(dest)
        } catch (e: IllegalArgumentException) {
            return ResultatOutil.Refuse("adresse invalide : ${e.message}")
        }

        val cfg = configurationFederation()
        val cibleZone = zoneCible?.trim()?.takeIf { it.isNotEmpty() } ?: cfg.zoneLocale
        val decision = PolitiqueFederation(cfg).evaluerTraversee(
            zoneOrigineId = cfg.zoneLocale,
            zoneDestinationId = cibleZone,
            estOrdre = true,
            sujet = "ordres-etienne",
        )
        val autorisee = when (decision) {
            is DecisionTraversee.Refusee -> return ResultatOutil.Refuse("ordre refusé par la fédération : ${decision.raison}")
            is DecisionTraversee.Autorisee -> decision
        }

        val coordAttendu = autorisee.zoneDestination.coordinateurHost
            ?: return ResultatOutil.Refuse("aucun coordinateur défini pour la zone '$cibleZone'")
        if (adresse.host != coordAttendu) {
            return ResultatOutil.Refuse("un ordre pour la zone '$cibleZone' doit viser son coordinateur '$coordAttendu', pas '${adresse.host}'")
        }

        return ResultatOutil.ConfirmationBiometriqueRequise(
            DemandeConfirmationBiometrique(
                destinataire = dest,
                texteExact = body,
                zoneOrigine = cfg.zoneLocale,
                zoneCible = cibleZone,
                estInterZone = autorisee.estInterZone,
                organisationsCible = autorisee.zoneDestination.organisations,
                avertissementCriticite = autorisee.avertissementCriticite,
                exigePlanPuisSecondeEmpreinte = true,
            )
        )
    }
}

sealed class ExecutionPremierPlan<out T> {
    data class Execute<T>(val resultat: T) : ExecutionPremierPlan<T>()
    data class EnAttentePremierPlan(val message: String, val positionFile: Int) : ExecutionPremierPlan<Nothing>()
    data class FilePleine(val message: String) : ExecutionPremierPlan<Nothing>()
}

/**
 * Garde-fou contre `BACKGROUND_USE_BLOCKED` (ML Kit GenAI / Gemini Nano exige le premier plan) :
 * si l'app n'est pas visible, la demande est mise dans une file bornée et un message clair est renvoyé
 * (jamais d'appel IA en arrière-plan, jamais de plantage).
 */
class GestionnairePremierPlan(private val capaciteMax: Int = CAPACITE_DEFAUT) {
    init {
        require(capaciteMax in 1..100) { "capacité de file hors bornes : $capaciteMax" }
    }

    @Volatile
    var auPremierPlan: Boolean = false
        private set

    private val file = ArrayDeque<String>()

    fun definirPremierPlan(visible: Boolean) {
        auPremierPlan = visible
    }

    @Synchronized
    fun enAttenteCount(): Int = file.size

    @Synchronized
    fun <T> soumettreSiPremierPlan(identifiantDemande: String, action: () -> T): ExecutionPremierPlan<T> {
        if (auPremierPlan) {
            return ExecutionPremierPlan.Execute(action())
        }
        if (file.size >= capaciteMax) {
            return ExecutionPremierPlan.FilePleine(
                "File d'attente pleine ($capaciteMax) : ouvrir AgentBus au premier plan pour Gemini Nano (BACKGROUND_USE_BLOCKED)."
            )
        }
        file.addLast(identifiantDemande)
        return ExecutionPremierPlan.EnAttentePremierPlan(
            message = "AgentBus est en arrière-plan : ouvrez l'application au premier plan pour lancer Gemini Nano.",
            positionFile = file.size,
        )
    }

    @Synchronized
    fun drainerEnAttente(): List<String> {
        val out = file.toList()
        file.clear()
        return out
    }

    companion object {
        const val CAPACITE_DEFAUT = 16
    }
}
