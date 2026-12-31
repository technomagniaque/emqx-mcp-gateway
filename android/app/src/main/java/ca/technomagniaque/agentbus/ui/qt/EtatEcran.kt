package ca.technomagniaque.agentbus.ui.qt

import ca.technomagniaque.agentbus.bus.Addressing
import ca.technomagniaque.agentbus.bus.BusMessage
import ca.technomagniaque.agentbus.bus.CanonicalJson
import ca.technomagniaque.agentbus.federation.MaZone
import ca.technomagniaque.agentbus.mqtt.BusState
import ca.technomagniaque.agentbus.mqtt.StatutListeAgents
import java.time.Instant
import java.time.ZoneId

enum class PhaseInvitation { REPOS, VERIFICATION, APERCU, INSCRIPTION, REFUS }

data class InvitationEcran(
    val phase: PhaseInvitation = PhaseInvitation.REPOS,
    val titre: String = "",
    val resume: String = "",
    val avertissement: String = "",
    val message: String = "",
    val numero: Int = 0,
)

data class EnvoiEcran(val numero: Int = 0, val reussi: Boolean = false, val refus: String = "")

/** Message parti de ce téléphone, gardé en mémoire seulement. [issue] est fixée quand il quitte la file d'attente. */
data class MessageEnvoye(
    val id: String,
    val cle: String,
    val texte: String,
    val instant: Instant,
    val idBus: String?,
    val issue: String? = null,
)

data class AffichageEcran(val sombre: Boolean = false, val echelleTexte: Double = 1.0)

data class MessageEcran(
    val id: String,
    val deMoi: Boolean,
    val texte: String,
    val heure: String,
    val jour: String,
    val mention: String,
    val remise: String,
)

data class ConversationEcran(
    val cle: String,
    val zone: String?,
    val apercu: String,
    val heure: String,
    val jour: String,
    val peutRepondre: Boolean,
    val masques: Int,
    val messages: List<MessageEcran>,
)

/** [adresse] sert à l'envoi côté Kotlin ; l'écran ne connaît que [cle]. */
data class DestinataireEcran(val cle: String, val adresse: String, val zone: String?, val role: String)

data class EntreesEcran(
    val zone: MaZone?,
    val erreurZone: String?,
    val bus: BusState,
    val accesRetire: Boolean = false,
    val invitation: InvitationEcran = InvitationEcran(),
    val envoyes: List<MessageEnvoye> = emptyList(),
    val fuseau: ZoneId,
    val maintenant: Instant,
    val envoi: EnvoiEcran = EnvoiEcran(),
    val affichage: AffichageEcran = AffichageEcran(),
    val version: String = "",
)

/**
 * Tout ce que l'écran Qt reçoit, en un seul objet immuable. Il ne contient ni clé, ni certificat,
 * ni code d'invitation : chaque nom de champ est relu par [CLES_PERMISES] dans les essais.
 */
data class EtatEcran(
    val zone: Map<String, Any?>,
    val connexion: Map<String, Any?>,
    val statutAgents: String,
    val agents: List<Pair<String, String>>,
    val cleOrdres: Map<String, Any?>,
    val invitation: InvitationEcran,
    val envoi: EnvoiEcran,
    val conversations: List<ConversationEcran>,
    val destinataires: List<DestinataireEcran>,
    val alertes: List<Pair<String, String>>,
    val affichage: AffichageEcran,
    val version: String,
) {
    fun toJson(): String = CanonicalJson.compact(
        linkedMapOf(
            "v" to VERSION,
            "zone" to zone,
            "connexion" to connexion,
            "agents" to linkedMapOf(
                "statut" to statutAgents,
                "liste" to agents.map { linkedMapOf("adresse" to it.first, "presence" to it.second) },
            ),
            "cleOrdres" to cleOrdres,
            "invitation" to linkedMapOf(
                "phase" to invitation.phase.name.lowercase(),
                "titre" to TexteSur.nom(invitation.titre, 400),
                "resume" to TexteSur.message(invitation.resume, 2_000),
                "avertissement" to TexteSur.message(invitation.avertissement, 1_000),
                "message" to TexteSur.technique(invitation.message),
                "numero" to invitation.numero,
            ),
            "conversations" to conversations.map { c ->
                linkedMapOf(
                    "cle" to c.cle,
                    "zone" to c.zone.orEmpty(),
                    "apercu" to c.apercu,
                    "heure" to c.heure,
                    "jour" to c.jour,
                    "peutRepondre" to c.peutRepondre,
                    "masques" to c.masques,
                    "messages" to c.messages.map { m ->
                        linkedMapOf(
                            "id" to m.id, "deMoi" to m.deMoi, "texte" to m.texte, "heure" to m.heure,
                            "jour" to m.jour, "mention" to m.mention, "remise" to m.remise,
                        )
                    },
                )
            },
            "destinataires" to destinataires.map {
                linkedMapOf("cle" to it.cle, "zone" to it.zone.orEmpty(), "role" to it.role)
            },
            "envoi" to linkedMapOf(
                "numero" to envoi.numero, "reussi" to envoi.reussi, "refus" to TexteSur.technique(envoi.refus),
            ),
            "alertes" to alertes.map { linkedMapOf("niveau" to it.first, "texte" to it.second) },
            "application" to linkedMapOf("version" to version),
            "affichage" to linkedMapOf("sombre" to affichage.sombre, "echelleTexte" to affichage.echelleTexte),
        ),
    )

    companion object {
        const val VERSION = 1
        /** Au-delà, les messages les plus anciens ne sont pas envoyés à l'écran et sont comptés dans `masques`. */
        const val BUDGET_TEXTE = 400_000
        private const val MAX_AGENTS = 500
        private const val MAX_APERCU = 120

        val CLES_PERMISES: Set<String> = setOf(
            "v", "zone", "statut", "nom", "organisation", "identite", "controleur", "criticite", "erreur",
            "connexion", "code", "adresse", "passerelle", "chiffrement",
            "agents", "liste", "presence", "cleOrdres", "libelle",
            "invitation", "phase", "titre", "resume", "avertissement", "message", "numero",
            "conversations", "cle", "apercu", "heure", "jour", "peutRepondre", "masques", "messages",
            "id", "deMoi", "texte", "mention", "remise",
            "destinataires", "role", "envoi", "reussi", "refus",
            "alertes", "niveau", "application", "version", "affichage", "sombre", "echelleTexte",
        )

        fun fabriquer(e: EntreesEcran): EtatEcran {
            val conversations = conversations(e)
            return EtatEcran(
                zone = blocZone(e),
                connexion = linkedMapOf(
                    "code" to codeConnexion(e),
                    "adresse" to TexteSur.nom(e.bus.address),
                    "passerelle" to TexteSur.nom(e.bus.endpoint),
                    "chiffrement" to TexteSur.nom(e.bus.tls),
                ),
                statutAgents = statutAgents(e.bus),
                agents = e.bus.agents.take(MAX_AGENTS).map { TexteSur.nom(it.address) to TexteSur.nom(it.status) },
                cleOrdres = linkedMapOf(
                    "code" to e.bus.statutCleOrdres.name.lowercase(),
                    "libelle" to e.bus.statutCleOrdres.libelleUi,
                ),
                invitation = e.invitation,
                envoi = e.envoi,
                conversations = conversations,
                destinataires = destinataires(e),
                alertes = alertes(e.bus),
                affichage = e.affichage,
                version = e.version,
            )
        }

        private fun blocZone(e: EntreesEcran): Map<String, Any?> {
            val z = e.zone
            return linkedMapOf(
                "statut" to when {
                    z != null -> "inscrite"
                    e.erreurZone != null -> "illisible"
                    else -> "aucune"
                },
                "nom" to TexteSur.nom(z?.nomZone.orEmpty()),
                "organisation" to TexteSur.nom(z?.nomOrganisation.orEmpty()),
                "identite" to TexteSur.nom(z?.identiteMachine.orEmpty()),
                "controleur" to TexteSur.nom(z?.groupe?.controleurAdresse.orEmpty()),
                "criticite" to z?.criticite?.name?.lowercase().orEmpty(),
                "erreur" to TexteSur.technique(e.erreurZone.orEmpty()),
            )
        }

        private fun codeConnexion(e: EntreesEcran): String {
            val c = e.bus.connection
            return when {
                e.zone == null -> "sans_zone"
                c == "connecté" -> "connecte"
                e.accesRetire -> "revoque"
                c == "pas de réseau" -> "sans_reseau"
                c.startsWith("connexion") || c.startsWith("reconnexion") -> "en_cours"
                else -> "coupe"
            }
        }

        /** Une liste reçue avant une coupure n'est plus à jour : elle redevient « non reçue ». */
        private fun statutAgents(b: BusState): String = when {
            b.statutListeAgents == StatutListeAgents.NON_PERMISE -> "non_permise"
            b.connection != "connecté" -> "non_recue"
            b.statutListeAgents == StatutListeAgents.NON_RECUE && b.agents.isEmpty() -> "non_recue"
            b.agents.isEmpty() -> "vide"
            else -> "recue"
        }

        private fun alertes(b: BusState): List<Pair<String, String>> = buildList {
            b.lastError?.let { add("erreur" to TexteSur.technique(it)) }
            b.avertissementStockage?.let { add("attention" to TexteSur.technique(it)) }
            if (b.revocationsAbimees) {
                add("erreur" to "Le fichier local des révocations est abîmé : les révocations précédentes ne sont plus garanties.")
            }
            if (b.revocationSilencieuse) {
                add("attention" to "Aucune nouvelle liste de révocation depuis plus de 30 jours.")
            }
        }

        // --- conversations -------------------------------------------------------------

        private fun sansInstance(adresse: String): String = adresse.substringBefore('/')

        internal fun cle(adresse: String, zoneOrigine: String?, zoneLocale: String?): String {
            val nom = TexteSur.nom(sansInstance(adresse))
            val autre = zoneOrigine?.takeIf { it != zoneLocale } ?: return nom
            return "$nom · ${TexteSur.nom(autre, 100)}"
        }

        private fun adresseValide(adresse: String): Boolean = runCatching {
            val a = Addressing.parseAddress(adresse)
            a.kind != Addressing.WILDCARD && a.host != Addressing.WILDCARD
        }.getOrDefault(false) && '@' in adresse

        private class Ligne(val cle: String, val zone: String?, val instant: Instant, val texte: String, val recu: BusMessage?, val parti: MessageEnvoye?)

        private fun conversations(e: EntreesEcran): List<ConversationEcran> {
            val locale = e.zone?.zoneId
            val lignes = e.bus.inbox.map { m ->
                Ligne(
                    cle(m.from, m.zoneOrigine, locale), m.zoneOrigine?.takeIf { it != locale },
                    HeureLocale.instant(m.receivedAt) ?: Instant.EPOCH, TexteSur.message(m.text), m, null,
                )
            } + e.envoyes.map { m -> Ligne(m.cle, null, m.instant, TexteSur.message(m.texte), null, m) }

            // Le budget va aux messages les plus récents, toutes conversations confondues.
            var reste = BUDGET_TEXTE
            val gardees = mutableSetOf<Ligne>()
            for (l in lignes.sortedByDescending { it.instant }) {
                reste -= l.texte.length + 200
                if (reste < 0) break
                gardees += l
            }
            val joignables = destinataires(e).mapTo(mutableSetOf()) { it.cle }
            return lignes.groupBy { it.cle }.map { (cle, toutes) ->
                val fil = toutes.sortedBy { it.instant }
                val dernier = fil.last()
                val iso = dernier.instant.toString()
                dernier.instant to ConversationEcran(
                    cle = cle,
                    zone = toutes.firstNotNullOfOrNull { it.zone }?.let { TexteSur.nom(it, 100) },
                    apercu = TexteSur.nom(dernier.texte.replace('\n', ' '), MAX_APERCU),
                    heure = HeureLocale.heure(iso, e.fuseau),
                    jour = HeureLocale.jour(iso, e.fuseau, e.maintenant),
                    peutRepondre = cle in joignables,
                    masques = fil.count { it !in gardees },
                    messages = fil.filter { it in gardees }.map { bulle(it, e) },
                )
            }.sortedByDescending { it.first }.map { it.second }
        }

        private fun bulle(l: Ligne, e: EntreesEcran): MessageEcran {
            val iso = l.instant.toString()
            return MessageEcran(
                id = TexteSur.nom(l.recu?.id ?: l.parti!!.id),
                deMoi = l.parti != null,
                texte = l.texte,
                heure = HeureLocale.heure(iso, e.fuseau),
                jour = HeureLocale.jour(iso, e.fuseau, e.maintenant),
                mention = l.recu?.let { TexteSur.nom((it.etiquetteSignature() + " " + it.resumeZone().orEmpty()).trim(), 300) }.orEmpty(),
                remise = l.parti?.let { p ->
                    p.issue ?: if (p.idBus != null && p.idBus in e.bus.messagesEnAttenteIds) "en_attente" else "envoye"
                }.orEmpty(),
            )
        }

        private fun destinataires(e: EntreesEcran): List<DestinataireEcran> {
            val zone = e.zone ?: return emptyList()
            val controleur = zone.groupe.controleurAdresse
            val candidats = buildList {
                add(DestinataireEcran(cle(controleur, null, null), controleur, null, "controleur"))
                e.bus.agents.take(MAX_AGENTS).forEach {
                    add(DestinataireEcran(cle(it.address, null, null), sansInstance(it.address), null, "en_ligne"))
                }
                e.bus.inbox.filter { it.avisRefus == null }.forEach { m ->
                    val autre = m.zoneOrigine?.takeIf { it != zone.zoneId }
                    add(DestinataireEcran(cle(m.from, m.zoneOrigine, zone.zoneId), sansInstance(m.from), autre, "correspondant"))
                }
            }
            return candidats.filter { adresseValide(it.adresse) }.distinctBy { it.cle }
        }
    }
}
