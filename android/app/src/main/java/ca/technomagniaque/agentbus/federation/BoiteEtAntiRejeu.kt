package ca.technomagniaque.agentbus.federation

import ca.technomagniaque.agentbus.bus.BusMessage
import ca.technomagniaque.agentbus.bus.CanonicalJson
import java.io.File
import java.io.FileOutputStream
import java.time.Instant

/**
 * Magasin atomique combinant la boîte de réception persistante et le registre anti-rejeu (P2).
 *
 * Message reçu et clé anti-rejeu sont toujours écrits **ensemble** dans un seul fichier JSON
 * (écriture temporaire + `fd.sync()` + renommage atomique). Si l'écriture sur disque échoue
 * (`stockage_indisponible`), ni l'anti-rejeu ni la boîte en mémoire ne sont modifiés, et aucun
 * accusé MQTT (`PUBACK`) ni accusé `pris` ne doit être envoyé.
 */
class BoiteEtAntiRejeu(
    private val fichierDisque: File? = null,
    private val maxMessages: Int = 200,
) {
    private val verrou = Any()
    val registre = RegistreAntiRejeu(null)
    private val messagesEnMemoire = ArrayDeque<BusMessage>()

    init {
        if (fichierDisque != null && fichierDisque.isFile) {
            chargerDepuisDisque()
        }
    }

    fun messages(): List<BusMessage> = synchronized(verrou) { messagesEnMemoire.toList() }

    /**
     * Enregistre **atomiquement** un message vérifié et sa clé d'anti-rejeu sur disque.
     * Jette [ErreurFederationProtocole] (`rejeu` ou `stockage_indisponible`) sans rien modifier
     * si le message est un doublon ou si l'écriture échoue.
     */
    fun enregistrerMessageEtRejeu(
        msg: BusMessage,
        expire: Instant,
        maintenant: Instant,
    ) {
        val org = msg.organisation
            ?: throw ErreurFederationProtocole("champ_invalide", "organisation absente du message")
        val zoneOrig = msg.zoneOrigine
            ?: throw ErreurFederationProtocole("champ_invalide", "zone_origine absente du message")
        synchronized(verrou) {
            val snapshotRejeu = registre.preparerNouvelEtat(org, zoneOrig, msg.id, expire, maintenant)
            val snapshotInbox = ArrayDeque(messagesEnMemoire)
            snapshotInbox.addFirst(msg)
            while (snapshotInbox.size > maxMessages) {
                snapshotInbox.removeLast()
            }
            persisterAtomique(snapshotRejeu, snapshotInbox.toList())
            registre.appliquerSnapshot(snapshotRejeu)
            messagesEnMemoire.clear()
            messagesEnMemoire.addAll(snapshotInbox)
        }
    }

    fun effacer() {
        synchronized(verrou) {
            registre.effacer()
            messagesEnMemoire.clear()
            fichierDisque?.delete()
        }
    }

    private fun chargerDepuisDisque() {
        val f = fichierDisque ?: return
        val brut = runCatching { f.readText(Charsets.UTF_8) }.getOrNull() ?: return
        val obj = runCatching { CanonicalJson.parseStrictObject(brut) }.getOrNull() ?: return
        val rejeuRaw = obj["rejeu"] as? List<*> ?: emptyList<Any?>()
        val rejeuMap = linkedMapOf<String, Long>()
        for (item in rejeuRaw) {
            val entry = item as? Map<*, *> ?: continue
            val cle = entry["cle"] as? String ?: continue
            val fin = (entry["fin"] as? Number)?.toLong() ?: continue
            rejeuMap[cle] = fin
        }
        val inboxRaw = obj["inbox"] as? List<*> ?: emptyList<Any?>()
        val loadedInbox = mutableListOf<BusMessage>()
        for (item in inboxRaw) {
            val m = item as? Map<*, *> ?: continue
            decoderMessage(m)?.let { loadedInbox += it }
        }
        synchronized(verrou) {
            registre.appliquerSnapshot(rejeuMap)
            messagesEnMemoire.clear()
            messagesEnMemoire.addAll(loadedInbox.take(maxMessages))
        }
    }

    private fun persisterAtomique(rejeu: Map<String, Long>, inbox: List<BusMessage>) {
        val f = fichierDisque ?: return
        try {
            if (f.isDirectory) {
                throw java.io.IOException("cible est un répertoire : ${f.absolutePath}")
            }
            val parent = f.parentFile
            if (parent != null && !parent.exists() && !parent.mkdirs()) {
                throw java.io.IOException("impossible de créer ${parent.absolutePath}")
            }
            val racine = linkedMapOf<String, Any?>(
                "v" to 1,
                "rejeu" to rejeu.entries.map { (cle, fin) ->
                    linkedMapOf("cle" to cle, "fin" to fin)
                },
                "inbox" to inbox.map(::encoderMessage),
            )
            val tmp = File(parent, "${f.name}.tmp")
            if (tmp.isDirectory) {
                throw java.io.IOException("temporaire invalide : ${tmp.absolutePath}")
            }
            FileOutputStream(tmp).use { out ->
                out.write(CanonicalJson.compact(racine).toByteArray(Charsets.UTF_8))
                out.fd.sync()
            }
            if (!tmp.renameTo(f)) {
                if (f.exists() && (!f.isFile || !f.delete())) {
                    throw java.io.IOException("impossible de remplacer ${f.name}")
                }
                if (!tmp.renameTo(f)) {
                    throw java.io.IOException("impossible de renommer vers ${f.name}")
                }
            }
        } catch (e: Exception) {
            throw ErreurFederationProtocole(
                "stockage_indisponible",
                "impossible d'enregistrer boîte et anti-rejeu sur disque : ${e.message ?: e::class.java.simpleName}",
            )
        }
    }

    private fun encoderMessage(m: BusMessage): Map<String, Any?> = linkedMapOf(
        "id" to m.id,
        "from" to m.from,
        "to" to m.to,
        "text" to m.text,
        "thread" to m.thread,
        "reply_to" to m.replyTo,
        "data" to m.data,
        "sent_at" to m.sentAt,
        "sender_account" to m.senderAccount,
        "signature_presente" to m.signaturePresente,
        "signature_verifiee" to m.signatureVerifiee,
        "received_at" to m.receivedAt,
        "organisation" to m.organisation,
        "zone_origine" to m.zoneOrigine,
        "zone_destination" to m.zoneDestination,
        "chemin_sauts" to m.cheminSauts,
        "provenance_non_verifiee" to m.provenanceNonVerifiee,
        "expire_epoch_sec" to m.expireEpochSec,
    )

    private fun decoderMessage(m: Map<*, *>): BusMessage? {
        val id = m["id"] as? String ?: return null
        val from = m["from"] as? String ?: return null
        val to = m["to"] as? String ?: return null
        val text = m["text"] as? String ?: return null
        val receivedAt = m["received_at"] as? String ?: return null
        return BusMessage(
            id = id,
            from = from,
            to = to,
            text = text,
            thread = m["thread"] as? String,
            replyTo = m["reply_to"] as? String,
            data = m["data"],
            sentAt = m["sent_at"] as? String,
            senderAccount = (m["sender_account"] as? String) ?: "",
            signaturePresente = m["signature_presente"] == true,
            signatureVerifiee = m["signature_verifiee"] == true,
            receivedAt = receivedAt,
            organisation = m["organisation"] as? String,
            zoneOrigine = m["zone_origine"] as? String,
            zoneDestination = m["zone_destination"] as? String,
            cheminSauts = (m["chemin_sauts"] as? Number)?.toInt() ?: 0,
            provenanceNonVerifiee = m["provenance_non_verifiee"] as? String,
            expireEpochSec = (m["expire_epoch_sec"] as? Number)?.toLong(),
        )
    }
}
