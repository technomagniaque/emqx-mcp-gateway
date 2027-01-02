package ca.technomagniaque.agentbus.bus

import ca.technomagniaque.agentbus.federation.AvisRefusPasserelle
import ca.technomagniaque.agentbus.federation.ConfianceLocale
import ca.technomagniaque.agentbus.federation.EnveloppeMessage
import ca.technomagniaque.agentbus.federation.ErreurFederationProtocole
import ca.technomagniaque.agentbus.federation.LectureStricteProtocole
import ca.technomagniaque.agentbus.federation.MaZone
import ca.technomagniaque.agentbus.federation.RegistreAntiRejeu
import java.time.Instant
import java.util.UUID

/** Message reçu dans la boîte de réception (enveloppe fédérée § 4, avis passerelle, ou bus local). */
class BusMessage(
    val id: String,
    val from: String,
    val to: String,
    val text: String,
    val thread: String?,
    val replyTo: String?,
    data: Any?,
    val sentAt: String?,
    val senderAccount: String,
    val signaturePresente: Boolean = false,
    val signatureVerifiee: Boolean = false,
    val receivedAt: String,
    val organisation: String? = null,
    val zoneOrigine: String? = null,
    val zoneDestination: String? = null,
    val cheminSauts: Int = 0,
    val provenanceNonVerifiee: String? = null,
    val avisRefus: AvisRefusPasserelle? = null,
    val expireEpochSec: Long? = null,
    val dataJson: String? = null,
    val doublonPossible: Boolean = false,
) {
    private val dataBrute: Any? = if (dataJson == null) data else null

    /** Décodage paresseux à l'affichage ; la boîte et la mémoire ne retiennent que [dataJson]. */
    val data: Any?
        get() = dataBrute ?: dataJson?.let { runCatching { CanonicalJson.parse(it) }.getOrNull() }

    /** Copie allégée qui ne retient aucune arborescence décodée en mémoire. */
    fun allegePourStockage(avecDoublonPossible: Boolean = doublonPossible): BusMessage {
        val json = dataJson ?: dataBrute?.let { CanonicalJson.compact(it) }
        return BusMessage(
            id = id,
            from = from,
            to = to,
            text = text,
            thread = thread,
            replyTo = replyTo,
            data = null,
            sentAt = sentAt,
            senderAccount = senderAccount,
            signaturePresente = signaturePresente,
            signatureVerifiee = signatureVerifiee,
            receivedAt = receivedAt,
            organisation = organisation,
            zoneOrigine = zoneOrigine,
            zoneDestination = zoneDestination,
            cheminSauts = cheminSauts,
            provenanceNonVerifiee = provenanceNonVerifiee,
            avisRefus = avisRefus,
            expireEpochSec = expireEpochSec,
            dataJson = json,
            doublonPossible = avecDoublonPossible,
        )
    }

    /** Libellé d'état de signature : jamais « vérifiée » sans preuve cryptographique locale. */
    fun etiquetteSignature(): String {
        val base = when {
            avisRefus != null -> ""
            provenanceNonVerifiee != null -> " [$provenanceNonVerifiee]"
            signatureVerifiee -> " [signature vérifiée]"
            signaturePresente -> " [signature non vérifiée]"
            else -> ""
        }
        return if (doublonPossible) "$base [doublon possible]" else base
    }

    /** Libellé de zone pour l'affichage (`null` uniquement pour un message local sans enveloppe). */
    fun resumeZone(): String? {
        val base = when {
            avisRefus != null -> when (avisRefus.code) {
                "non_lu" -> "[lecture non confirmée]"
                "rejeu" -> "[déjà pris en charge]"
                else -> "[avis passerelle ${avisRefus.code}]"
            }
            provenanceNonVerifiee != null -> "[$provenanceNonVerifiee]"
            zoneOrigine != null -> {
                val dest = if (zoneDestination != null && zoneOrigine != zoneDestination) {
                    "inter-zone $zoneOrigine -> $zoneDestination"
                } else {
                    "zone $zoneOrigine"
                }
                val sauts = if (cheminSauts > 0) ", $cheminSauts saut(s)" else ""
                "[$dest$sauts]"
            }
            else -> null
        }
        return when {
            !doublonPossible -> base
            base == null -> "[doublon possible]"
            else -> "$base [doublon possible]"
        }
    }

    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is BusMessage) return false
        return id == other.id &&
            from == other.from &&
            to == other.to &&
            text == other.text &&
            thread == other.thread &&
            replyTo == other.replyTo &&
            dataJson == other.dataJson &&
            dataBrute == other.dataBrute &&
            sentAt == other.sentAt &&
            senderAccount == other.senderAccount &&
            signaturePresente == other.signaturePresente &&
            signatureVerifiee == other.signatureVerifiee &&
            receivedAt == other.receivedAt &&
            organisation == other.organisation &&
            zoneOrigine == other.zoneOrigine &&
            zoneDestination == other.zoneDestination &&
            cheminSauts == other.cheminSauts &&
            provenanceNonVerifiee == other.provenanceNonVerifiee &&
            avisRefus == other.avisRefus &&
            expireEpochSec == other.expireEpochSec &&
            doublonPossible == other.doublonPossible
    }

    override fun hashCode(): Int = java.util.Objects.hash(id, from, to, text, receivedAt, doublonPossible)

    fun copy(
        id: String = this.id,
        from: String = this.from,
        to: String = this.to,
        text: String = this.text,
        thread: String? = this.thread,
        replyTo: String? = this.replyTo,
        data: Any? = this.dataBrute,
        sentAt: String? = this.sentAt,
        senderAccount: String = this.senderAccount,
        signaturePresente: Boolean = this.signaturePresente,
        signatureVerifiee: Boolean = this.signatureVerifiee,
        receivedAt: String = this.receivedAt,
        organisation: String? = this.organisation,
        zoneOrigine: String? = this.zoneOrigine,
        zoneDestination: String? = this.zoneDestination,
        cheminSauts: Int = this.cheminSauts,
        provenanceNonVerifiee: String? = this.provenanceNonVerifiee,
        avisRefus: AvisRefusPasserelle? = this.avisRefus,
        expireEpochSec: Long? = this.expireEpochSec,
        dataJson: String? = if (data === this.dataBrute) this.dataJson else null,
        doublonPossible: Boolean = this.doublonPossible,
    ): BusMessage = BusMessage(
        id = id,
        from = from,
        to = to,
        text = text,
        thread = thread,
        replyTo = replyTo,
        data = data,
        sentAt = sentAt,
        senderAccount = senderAccount,
        signaturePresente = signaturePresente,
        signatureVerifiee = signatureVerifiee,
        receivedAt = receivedAt,
        organisation = organisation,
        zoneOrigine = zoneOrigine,
        zoneDestination = zoneDestination,
        cheminSauts = cheminSauts,
        provenanceNonVerifiee = provenanceNonVerifiee,
        avisRefus = avisRefus,
        expireEpochSec = expireEpochSec,
        dataJson = dataJson,
        doublonPossible = doublonPossible,
    )
}

/** Agent présent sur le bus (topic `agents/presence/<host>/<kind>/<instance>` ou passerelle). */
data class AgentPresence(val address: String, val status: String, val description: String)

/**
 * Construction et lecture des charges du bus et des enveloppes § 4 sur passerelle.
 */
object BusProtocol {
    const val KIND = "agent"
    const val MAX_TEXT_LEN = 64 * 1024
    const val MAX_DATA_LEN = 16 * 1024
    const val PRESENCE_EXPIRY_SEC = 120L
    const val PRESENCE_REFRESH_SEC = 60L
    const val MESSAGE_EXPIRY_SEC = 24L * 3600
    const val VERSION = "android-0.1.0"

    fun newId(): String = UUID.randomUUID().toString().replace("-", "")

    /** Charge d'un message local : `{id, from, to, text, thread, reply_to, data, sent_at}`. */
    fun buildMessage(
        me: Address,
        to: String,
        text: String,
        thread: String? = null,
        replyTo: String? = null,
        data: Any? = null,
        now: Instant = Instant.now(),
        id: String = newId(),
    ): Pair<Address, LinkedHashMap<String, Any?>> {
        require(text.length <= MAX_TEXT_LEN) { "message trop long (> $MAX_TEXT_LEN caractères)" }
        val target = Addressing.parseAddress(to)
        if (data != null) {
            require(CanonicalJson.compact(data).toByteArray().size <= MAX_DATA_LEN) {
                "champ data trop volumineux (> $MAX_DATA_LEN octets)"
            }
        }
        val payload = linkedMapOf<String, Any?>(
            "id" to id,
            "from" to me.toString(),
            "to" to target.toString(),
            "text" to text,
            "thread" to (thread ?: id),
            "reply_to" to replyTo,
            "data" to data,
            "sent_at" to OrderSignature.isoUtc(now),
        )
        return target to payload
    }

    fun buildPresence(me: Address, status: String, description: String, startedAt: String, now: Instant = Instant.now()): Map<String, Any?> =
        linkedMapOf(
            "address" to me.toString(),
            "kind" to me.kind,
            "host" to me.host,
            "instance" to me.instance,
            "persistent" to false,
            "description" to description,
            "status" to status,
            "version" to VERSION,
            "started_at" to startedAt,
            "updated_at" to OrderSignature.isoUtc(now),
        )

    /**
     * Lit un message entrant :
     * - avis de refus passerelle `{"v":1,"avis":{"id","code","raison"}}` ;
     * - enveloppe § 4 `{"v":1,"corps",...,"chemin"}` vérifiée strictement pour le téléphone ;
     * - ou message local simple sans `data.federation`.
     */
    fun parseIncoming(
        me: Address,
        topic: String,
        payload: ByteArray,
        now: Instant = Instant.now(),
        zone: MaZone? = null,
        confiance: ConfianceLocale? = null,
        deposantMtls: String? = null,
        antiRejeu: RegistreAntiRejeu? = null,
        onRejetEnveloppe: ((ErreurFederationProtocole) -> Unit)? = null,
        estMessageEnvoyeRecemment: ((String) -> Boolean)? = null,
        onRevocationsRecues: ((List<String>) -> Unit)? = null,
        onPrisRecus: ((List<String>) -> Unit)? = null,
        onRevocationsDePanneRecues: ((List<String>, List<ca.technomagniaque.agentbus.federation.PaireRevocationPanne>) -> Unit)? = null,
    ): BusMessage? {
        val brut = payload.toString(Charsets.UTF_8)
        val avis = try {
            AvisRefusPasserelle.analyserOuNull(brut)
        } catch (e: ErreurFederationProtocole) {
            onRejetEnveloppe?.invoke(e)
            return null
        }
        if (avis != null) {
            val idAvis = avis.id
            if (idAvis != null && (zone != null || estMessageEnvoyeRecemment != null)) {
                val reconnu = estMessageEnvoyeRecemment?.invoke(idAvis) == true
                if (!reconnu) {
                    onRejetEnveloppe?.invoke(
                        ErreurFederationProtocole("avis_non_sollicite", "avis de refus ignoré : message '$idAvis' inconnu localement")
                    )
                    return null
                }
            }
            return BusMessage(
                id = idAvis ?: newId(),
                from = "passerelle",
                to = me.toString(),
                text = avis.messageLisible(),
                thread = null,
                replyTo = idAvis,
                data = null,
                sentAt = LectureStricteProtocole.ecrireDateUtc(now),
                senderAccount = "passerelle",
                signaturePresente = false,
                signatureVerifiee = false,
                receivedAt = OrderSignature.isoUtc(now),
                avisRefus = avis,
            )
        }

        val data = try {
            CanonicalJson.parse(brut)
        } catch (_: IllegalArgumentException) {
            if (zone != null) {
                onRejetEnveloppe?.invoke(ErreurFederationProtocole("format_invalide", "message entrant invalide dans une zone"))
            }
            return null
        } as? Map<*, *> ?: run {
            if (zone != null) {
                onRejetEnveloppe?.invoke(ErreurFederationProtocole("format_invalide", "objet JSON attendu dans une zone"))
            }
            return null
        }

        if (data.containsKey("corps") && data.containsKey("chemin")) {
            if (zone == null || confiance == null) {
                onRejetEnveloppe?.invoke(
                    ErreurFederationProtocole("configuration_manquante", "enveloppe reçue sans zone inscrite")
                )
                return null
            }
            val verif = try {
                EnveloppeMessage.verifierReceptionTelephone(
                    brut = brut,
                    confiance = confiance,
                    moi = "${zone.organisationId}/${zone.cnCertificat}",
                    zone = zone.zoneId,
                    deposant = deposantMtls,
                    maintenant = now,
                    antiRejeu = antiRejeu,
                )
            } catch (e: ErreurFederationProtocole) {
                onRejetEnveloppe?.invoke(e)
                return null
            }
            val m = verif.message
            if (m.de.toString() == me.toString()) return null
            return BusMessage(
                id = m.id,
                from = m.de.toString(),
                to = m.vers.toString(),
                text = m.texte,
                thread = m.fil,
                replyTo = m.reponseA,
                data = null,
                sentAt = LectureStricteProtocole.ecrireDateUtc(m.emis),
                senderAccount = verif.chemin.lastOrNull()?.nom ?: "passerelle",
                signaturePresente = true,
                signatureVerifiee = verif.origineVerifiee,
                receivedAt = OrderSignature.isoUtc(now),
                organisation = m.organisation,
                zoneOrigine = m.zoneOrigine,
                zoneDestination = m.zoneDestination,
                cheminSauts = verif.chemin.size,
                provenanceNonVerifiee = if (verif.origineVerifiee) null else EnveloppeMessage.TEXTE_ORIGINE_INCONNUE,
                expireEpochSec = m.expire.epochSecond,
                dataJson = m.donnees?.let { CanonicalJson.compact(it) },
            )
        }

        if (zone != null) {
            val estRevocations = data["v"] == java.math.BigInteger.ONE &&
                data["revocations"] is List<*> &&
                (data["revocations_de_panne"] == null || data["revocations_de_panne"] is List<*>) &&
                (data.keys - setOf("v", "revocations", "revocations_de_panne")).isEmpty()
            if (estRevocations) {
                val rawList = data["revocations"] as List<*>
                if (rawList.size > 256 || rawList.any { it !is String }) {
                    onRejetEnveloppe?.invoke(
                        ErreurFederationProtocole("champ_invalide", "liste de révocations invalide"),
                    )
                    return null
                }
                val textes = rawList.filterIsInstance<String>()
                try {
                    val (pannes, erreursPannes) = data["revocations_de_panne"]?.let {
                        ca.technomagniaque.agentbus.federation.RelaisPanne.lirePairesTolerant(it)
                    } ?: (emptyList<ca.technomagniaque.agentbus.federation.PaireRevocationPanne>() to emptyList())
                    when {
                        onRevocationsDePanneRecues != null -> onRevocationsDePanneRecues(textes, pannes)
                        onRevocationsRecues != null -> onRevocationsRecues(textes)
                        confiance != null -> {
                            val (apresDocs, ecartees) = ca.technomagniaque.agentbus.federation.Revocations.appliquer(confiance, textes, now)
                            ecartees.values.firstOrNull()?.let { throw it }
                            if (pannes.isNotEmpty()) {
                                val (_, ecarteesPanne) = ca.technomagniaque.agentbus.federation.RelaisPanne.appliquer(apresDocs, pannes, now)
                                ecarteesPanne.values.firstOrNull()?.let { throw it }
                            }
                        }
                    }
                    erreursPannes.firstOrNull()?.let { onRejetEnveloppe?.invoke(it) }
                } catch (e: ErreurFederationProtocole) {
                    onRejetEnveloppe?.invoke(e)
                }
                return null
            }
            val estPris = data["v"] == java.math.BigInteger.ONE &&
                data["pris"] is List<*> &&
                (data.keys - setOf("v", "pris")).isEmpty()
            if (estPris) {
                val rawList = data["pris"] as List<*>
                if (rawList.isEmpty() || rawList.size > 100 || rawList.any { it !is String || it.isEmpty() || it.length > 300 }) {
                    onRejetEnveloppe?.invoke(
                        ErreurFederationProtocole("champ_invalide", "accusé pris : 1 à 100 clés valides attendues"),
                    )
                    return null
                }
                onPrisRecus?.invoke(rawList.filterIsInstance<String>())
                return null
            }
            onRejetEnveloppe?.invoke(
                ErreurFederationProtocole("format_invalide", "message refusé : une enveloppe § 4 est obligatoire dans une zone")
            )
            return null
        }

        val from = data["from"]?.toString() ?: ""
        if (from == me.toString()) return null
        return BusMessage(
            id = (data["id"] as? String)?.take(64) ?: newId(),
            from = from,
            to = data["to"]?.toString() ?: "",
            text = data["text"]?.toString() ?: "",
            thread = data["thread"] as? String,
            replyTo = data["reply_to"] as? String,
            data = null,
            sentAt = data["sent_at"] as? String,
            senderAccount = Addressing.senderAccountFromTopic(topic),
            signaturePresente = data["signature"] is Map<*, *>,
            signatureVerifiee = false,
            receivedAt = OrderSignature.isoUtc(now),
            dataJson = data["data"]?.let { CanonicalJson.compact(it) },
        )
    }

    /** Présence retenue ; `null` = l'agent est parti (charge vide). */
    fun parsePresence(payload: ByteArray): AgentPresence? {
        if (payload.isEmpty()) return null
        val data = try {
            CanonicalJson.parse(payload.toString(Charsets.UTF_8))
        } catch (e: IllegalArgumentException) {
            return null
        } as? Map<*, *> ?: return null
        return AgentPresence(
            address = data["address"]?.toString() ?: return null,
            status = data["status"]?.toString() ?: "",
            description = data["description"]?.toString() ?: "",
        )
    }
}
