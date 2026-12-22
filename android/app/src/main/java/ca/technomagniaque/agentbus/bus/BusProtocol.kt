package ca.technomagniaque.agentbus.bus

import ca.technomagniaque.agentbus.federation.ProvenanceZone
import ca.technomagniaque.agentbus.federation.TraceZone
import java.time.Instant
import java.util.UUID

/** Message reçu dans la boîte de réception (champs du protocole + marques ajoutées à la réception). */
data class BusMessage(
    val id: String,
    val from: String,
    val to: String,
    val text: String,
    val thread: String?,
    val replyTo: String?,
    val data: Any?,
    val sentAt: String?,
    val senderAccount: String,
    val signaturePresente: Boolean = false,
    val signatureVerifiee: Boolean = false,
    val receivedAt: String,
    val traceZone: TraceZone? = null,
    val provenanceNonVerifiee: String? = null,
) {
    /** Libellé d'état de signature : jamais « [signé] » sans vérification cryptographique (lot 4d). */
    fun etiquetteSignature(): String = when {
        signatureVerifiee -> " [signature vérifiée]"
        signaturePresente -> " [signature non vérifiée]"
        else -> ""
    }

    /** Libellé de zone pour l'affichage (`null` uniquement si aucune trace fédérée n'était présente). */
    fun resumeZone(): String? = when {
        provenanceNonVerifiee != null -> "[provenance non vérifiée : $provenanceNonVerifiee]"
        traceZone != null -> traceZone.resumeCourt()
        else -> null
    }
}

/** Agent présent sur le bus (topic `agents/presence/<host>/<kind>/<instance>`, retenu). */
data class AgentPresence(val address: String, val status: String, val description: String)

/**
 * Construction et lecture des charges du bus, à l'identique de `hub.py`
 * (`send_from`, `publish_local_agent_presence`, `_on_agent_message`).
 */
object BusProtocol {
    const val HOST = "pixel11pro"
    const val KIND = "agent"
    const val ACCOUNT_ANONYMOUS = "anonymous"
    const val MAX_TEXT_LEN = 64 * 1024
    const val MAX_DATA_LEN = 16 * 1024
    const val PRESENCE_EXPIRY_SEC = 120L
    const val PRESENCE_REFRESH_SEC = 60L
    const val MESSAGE_EXPIRY_SEC = 24L * 3600
    const val VERSION = "android-0.1.0"

    fun newId(): String = UUID.randomUUID().toString().replace("-", "")

    /** Charge d'un message : `{id, from, to, text, thread, reply_to, data, sent_at}` (ordre de `hub.py`). */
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

    /** Lit un message entrant ; `null` si la charge n'est pas un objet JSON ou si c'est notre propre message. */
    fun parseIncoming(me: Address, topic: String, payload: ByteArray, now: Instant = Instant.now()): BusMessage? {
        val data = try {
            CanonicalJson.parse(payload.toString(Charsets.UTF_8))
        } catch (e: IllegalArgumentException) {
            return null
        } as? Map<*, *> ?: return null
        val from = data["from"]?.toString() ?: ""
        if (from == me.toString()) return null
        val msgData = data["data"]
        val provenance = TraceZone.extraireProvenance(msgData)
        return BusMessage(
            id = (data["id"] as? String)?.take(64) ?: newId(),
            from = from,
            to = data["to"]?.toString() ?: "",
            text = data["text"]?.toString() ?: "",
            thread = data["thread"] as? String,
            replyTo = data["reply_to"] as? String,
            data = msgData,
            sentAt = data["sent_at"] as? String,
            senderAccount = Addressing.senderAccountFromTopic(topic),
            signaturePresente = data["signature"] is Map<*, *>,
            signatureVerifiee = false,
            receivedAt = OrderSignature.isoUtc(now),
            traceZone = (provenance as? ProvenanceZone.Trace)?.trace,
            provenanceNonVerifiee = (provenance as? ProvenanceZone.NonVerifiee)?.raison,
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
