package ca.technomagniaque.agentbus.federation

import ca.technomagniaque.agentbus.bus.CanonicalJson
import java.io.File
import java.io.FileOutputStream
import java.io.IOException
import java.time.Instant
import java.util.Base64

data class MessageEnAttenteStocke(
    val id: String,
    val topic: String,
    val payload: ByteArray,
    val expireA: Instant,
    val delaiSec: Long,
    val estOrdre: Boolean = false,
    val avisPassagerCode: String? = null,
) {
    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is MessageEnAttenteStocke) return false
        return id == other.id &&
            topic == other.topic &&
            payload.contentEquals(other.payload) &&
            expireA == other.expireA &&
            delaiSec == other.delaiSec &&
            estOrdre == other.estOrdre &&
            avisPassagerCode == other.avisPassagerCode
    }

    override fun hashCode(): Int {
        var result = id.hashCode()
        result = 31 * result + topic.hashCode()
        result = 31 * result + payload.contentHashCode()
        result = 31 * result + expireA.hashCode()
        result = 31 * result + delaiSec.hashCode()
        result = 31 * result + estOrdre.hashCode()
        result = 31 * result + (avisPassagerCode?.hashCode() ?: 0)
        return result
    }
}

/**
 * Registre persistant de la file d'attente de remise des messages sortants (A91).
 * Les messages envoyés attendent ici un accusé `pris` ou un refus définitif, et survivent
 * à un arrêt brutal ou redémarrage du processus jusqu'à leur expiration.
 */
class RegistreMessagesAttente(
    private val fichier: File? = null,
    private val maxEntrees: Int = MAX_ENTREES,
    private val maxOctetsFichier: Int = MAX_OCTETS_FICHIER,
) {
    private val verrou = Any()
    private val entries = linkedMapOf<String, MessageEnAttenteStocke>()
    private var blocageEcriture = false

    @Volatile
    var avertissementChargement: String? = null
        private set

    init {
        chargerSiPresent()
    }

    companion object {
        private const val MAX_ENTREES = 200
        const val MAX_OCTETS_FICHIER = 4 * 1024 * 1024
        private val PREFIXE_JSON = "{\"messages\":[".toByteArray(Charsets.UTF_8)
        private val SUFFIXE_JSON = "],\"v\":1}".toByteArray(Charsets.UTF_8)

        fun effacerFichiers(fichier: File): Boolean {
            val okTmp = File(fichier.parentFile, "${fichier.name}.tmp").let { !it.exists() || it.delete() }
            val okPrincipal = !fichier.exists() || fichier.delete()
            val okCopies = fichier.parentFile
                ?.listFiles { _, name -> name.startsWith("${fichier.name}.illisible-") }
                ?.all { it.delete() } ?: true
            return okTmp && okPrincipal && okCopies
        }
    }

    private fun renommerDeCote(f: File): File? {
        val parent = f.parentFile
        val base = "${f.name}.illisible-${System.currentTimeMillis()}"
        var cand = File(parent, base)
        var idx = 1
        while (cand.exists()) {
            cand = File(parent, "$base-${idx++}")
        }
        return if (f.renameTo(cand)) cand else null
    }

    private fun chargerSiPresent() {
        val f = fichier ?: return
        if (!f.exists()) return
        if (!f.isFile) {
            blocageEcriture = true
            avertissementChargement = "File d'attente locale inaccessible : le fichier existant est conservé."
            return
        }
        try {
            if (f.length() > maxOctetsFichier.toLong()) {
                throw IllegalArgumentException("taille excessive (${f.length()} octets)")
            }
            val brut = f.readText(Charsets.UTF_8)
            val obj = CanonicalJson.parseStrictObject(brut, maxOctetsFichier)
            val v = (obj["v"] as? Number)?.toLong()
            if (v != 1L) throw IllegalArgumentException("version invalide : $v")
            val raw = obj["messages"] as? List<*> ?: throw IllegalArgumentException("champ 'messages' invalide")
            for (item in raw) {
                val m = item as? Map<*, *> ?: throw IllegalArgumentException("entrée invalide")
                val id = (m["id"] as? String)?.takeIf { it.isNotBlank() }
                    ?: throw IllegalArgumentException("id absent")
                val topic = (m["topic"] as? String)?.takeIf { it.isNotBlank() }
                    ?: throw IllegalArgumentException("topic absent")
                val payloadB64 = (m["payload_b64"] as? String)?.takeIf { it.isNotBlank() }
                    ?: throw IllegalArgumentException("payload absent")
                val payload = Base64.getDecoder().decode(payloadB64)
                val expSec = (m["expire_epoch_sec"] as? Number)?.toLong()
                    ?: throw IllegalArgumentException("expiration absente")
                val delaiSec = (m["delai_sec"] as? Number)?.toLong() ?: 60L
                val estOrdre = m["est_ordre"] == true
                val avisPassagerCode = (m["avis_passager_code"] as? String)?.takeIf { it.isNotBlank() }
                entries[id] = MessageEnAttenteStocke(
                    id = id,
                    topic = topic,
                    payload = payload,
                    expireA = Instant.ofEpochSecond(expSec),
                    delaiSec = delaiSec,
                    estOrdre = estOrdre,
                    avisPassagerCode = avisPassagerCode,
                )
            }
        } catch (_: OutOfMemoryError) {
            blocageEcriture = true
            avertissementChargement = "Mémoire insuffisante pour relire la file d'attente locale : conservée intacte."
        } catch (io: IOException) {
            blocageEcriture = true
            avertissementChargement = "File d'attente locale temporairement inaccessible (${io.message ?: io::class.java.simpleName}) : conservée intacte."
        } catch (e: Exception) {
            entries.clear()
            val sauvegarde = renommerDeCote(f)
            avertissementChargement = if (sauvegarde != null) {
                "File d'attente locale illisible (${e.message ?: e::class.java.simpleName}), conservée sous ${sauvegarde.name}."
            } else {
                blocageEcriture = true
                "File d'attente locale illisible (${e.message ?: e::class.java.simpleName}) et conservée sans remplacement."
            }
        }
    }

    private fun encoderEntreeJson(m: MessageEnAttenteStocke, enc: Base64.Encoder): String =
        CanonicalJson.compact(
            linkedMapOf<String, Any?>(
                "id" to m.id,
                "topic" to m.topic,
                "payload_b64" to enc.encodeToString(m.payload),
                "expire_epoch_sec" to m.expireA.epochSecond,
                "delai_sec" to m.delaiSec,
                "est_ordre" to m.estOrdre,
            ).apply {
                if (m.avisPassagerCode != null) put("avis_passager_code", m.avisPassagerCode)
            },
        )

    private fun bornerEtPreparerJson(
        snapshot: LinkedHashMap<String, MessageEnAttenteStocke>,
    ): LinkedHashMap<String, ByteArray> {
        val enc = Base64.getEncoder()
        val encodees = linkedMapOf<String, ByteArray>()
        var tailleContenu = 0L
        for ((id, m) in snapshot) {
            val octets = encoderEntreeJson(m, enc).toByteArray(Charsets.UTF_8)
            encodees[id] = octets
            tailleContenu += octets.size
        }
        fun tailleTotale(): Long {
            val virgules = if (encodees.size > 1) (encodees.size - 1).toLong() else 0L
            return PREFIXE_JSON.size.toLong() + SUFFIXE_JSON.size.toLong() + tailleContenu + virgules
        }
        while (encodees.isNotEmpty() && (encodees.size > maxEntrees || tailleTotale() > maxOctetsFichier.toLong())) {
            val cleAEvincer = snapshot.entries.firstOrNull { !it.value.estOrdre }?.key
                ?: snapshot.keys.firstOrNull()
                ?: break
            snapshot.remove(cleAEvincer)
            val retires = encodees.remove(cleAEvincer)
            if (retires != null) tailleContenu -= retires.size
        }
        return encodees
    }

    private fun persisterAtomique(
        snapshot: Map<String, MessageEnAttenteStocke>,
        encodeesPrecalculees: Map<String, ByteArray>? = null,
    ) {
        val f = fichier ?: return
        if (blocageEcriture) return
        val parent = f.parentFile
        if (parent != null && !parent.exists() && !parent.mkdirs()) return
        val tmp = File(parent, "${f.name}.tmp")
        if (tmp.isDirectory) return
        val enc = Base64.getEncoder()
        runCatching {
            FileOutputStream(tmp).use { out ->
                out.write(PREFIXE_JSON)
                var premier = true
                for ((id, m) in snapshot) {
                    if (!premier) out.write(','.code)
                    premier = false
                    val octets = encodeesPrecalculees?.get(id)
                        ?: encoderEntreeJson(m, enc).toByteArray(Charsets.UTF_8)
                    out.write(octets)
                }
                out.write(SUFFIXE_JSON)
                out.flush()
                out.fd.sync()
            }
            if (tmp.length() > maxOctetsFichier.toLong()) {
                tmp.delete()
                return
            }
            if (!tmp.renameTo(f)) {
                if (f.exists() && f.isFile) f.delete()
                tmp.renameTo(f)
            }
        }
    }

    fun actifs(maintenant: Instant): List<MessageEnAttenteStocke> = synchronized(verrou) {
        if (entries.entries.removeIf { !it.value.expireA.isAfter(maintenant) }) {
            val encodees = bornerEtPreparerJson(entries)
            persisterAtomique(entries, encodees)
        }
        entries.values.toList()
    }

    fun remplacerActifs(messages: List<MessageEnAttenteStocke>, maintenant: Instant) {
        synchronized(verrou) {
            entries.clear()
            for (m in messages) {
                if (m.expireA.isAfter(maintenant)) {
                    entries[m.id] = m
                }
            }
            val encodees = bornerEtPreparerJson(entries)
            persisterAtomique(entries, encodees)
        }
    }

    fun effacer(): Boolean = synchronized(verrou) {
        entries.clear()
        blocageEcriture = false
        avertissementChargement = null
        val f = fichier ?: return@synchronized true
        effacerFichiers(f)
    }
}
