package ca.technomagniaque.agentbus.federation

import ca.technomagniaque.agentbus.bus.CanonicalJson
import java.io.File
import java.io.FileOutputStream
import java.io.IOException
import java.time.Instant

data class OrdreSuivi(
    val id: String,
    val expireA: Instant,
    val estOrdre: Boolean,
    val refuseDefinitivement: Boolean,
    val abandonne: Boolean = false,
)

/**
 * Registre persistant des identifiants d'ordres et de messages envoyés récents (A111) :
 * - conservé après le `PUBACK` jusqu'à expiration (+ tolérance d'horloge), afin qu'un avis de refus
 *   ou un accusé `pris` reste reconnu après redémarrage de l'application ;
 * - mémorise également un refus définitif pour maintenir le statut de la clé d'ordres (A104).
 */
class RegistreOrdresSuivis(private val fichier: File? = null) {
    private val verrou = Any()
    private val entries = linkedMapOf<String, OrdreSuivi>()
    private var blocageEcriture = false

    init {
        chargerSiPresent()
    }

    companion object {
        private const val MAX_ENTREES = 500
        private const val TOLERANCE_S = LectureStricteProtocole.TOLERANCE_HORLOGE_S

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
            return
        }
        try {
            val brut = f.readText(Charsets.UTF_8)
            val obj = CanonicalJson.parseStrictObject(brut, 1024 * 1024)
            val v = (obj["v"] as? Number)?.toLong()
            if (v != 1L) throw IllegalArgumentException("version invalide : $v")
            val raw = obj["ordres"] as? List<*> ?: throw IllegalArgumentException("champ 'ordres' invalide")
            for (item in raw) {
                val m = item as? Map<*, *> ?: throw IllegalArgumentException("entrée invalide")
                val id = (m["id"] as? String)?.takeIf { it.isNotBlank() }
                    ?: throw IllegalArgumentException("id absent")
                val expSec = (m["expire_epoch_sec"] as? Number)?.toLong()
                    ?: throw IllegalArgumentException("expiration absente")
                val estOrdre = m["est_ordre"] == true
                val refuseDef = m["refuse_definitivement"] == true
                val abandonne = m["abandonne"] == true
                entries[id] = OrdreSuivi(id, Instant.ofEpochSecond(expSec), estOrdre, refuseDef, abandonne)
            }
        } catch (_: OutOfMemoryError) {
            blocageEcriture = true
        } catch (_: IOException) {
            blocageEcriture = true
        } catch (_: Exception) {
            entries.clear()
            if (renommerDeCote(f) == null) {
                blocageEcriture = true
            }
        }
    }

    private fun persisterAtomique(snapshot: Map<String, OrdreSuivi>) {
        val f = fichier ?: return
        if (blocageEcriture) return
        val parent = f.parentFile
        if (parent != null && !parent.exists() && !parent.mkdirs()) return
        val payload = CanonicalJson.compact(
            linkedMapOf(
                "v" to 1,
                "ordres" to snapshot.values.map { o ->
                    linkedMapOf(
                        "id" to o.id,
                        "expire_epoch_sec" to o.expireA.epochSecond,
                        "est_ordre" to o.estOrdre,
                        "refuse_definitivement" to o.refuseDefinitivement,
                        "abandonne" to o.abandonne,
                    )
                },
            ),
        )
        val tmp = File(parent, "${f.name}.tmp")
        if (tmp.isDirectory) return
        runCatching {
            FileOutputStream(tmp).use { out ->
                out.write(payload.toByteArray(Charsets.UTF_8))
                out.fd.sync()
            }
            if (!tmp.renameTo(f)) {
                if (f.exists() && f.isFile) f.delete()
                tmp.renameTo(f)
            }
        }
    }

    fun actifs(maintenant: Instant): List<OrdreSuivi> = synchronized(verrou) {
        if (entries.entries.removeIf { !it.value.expireA.isAfter(maintenant) }) {
            persisterAtomique(entries)
        }
        entries.values.toList()
    }

    fun enregistrer(id: String, expireA: Instant, estOrdre: Boolean, maintenant: Instant) {
        synchronized(verrou) {
            entries.entries.removeIf { !it.value.expireA.isAfter(maintenant) }
            val existant = entries[id]
            val finConservation = expireA.plusSeconds(TOLERANCE_S)
            entries[id] = OrdreSuivi(
                id = id,
                expireA = maxOf(finConservation, existant?.expireA ?: finConservation),
                estOrdre = estOrdre || (existant?.estOrdre == true),
                refuseDefinitivement = existant?.refuseDefinitivement == true,
            )
            while (entries.size > MAX_ENTREES) {
                val oldest = entries.keys.firstOrNull() ?: break
                entries.remove(oldest)
            }
            persisterAtomique(entries)
        }
    }

    fun marquerRefuseDefinitivement(id: String, maintenant: Instant) {
        synchronized(verrou) {
            entries.entries.removeIf { !it.value.expireA.isAfter(maintenant) }
            val existant = entries[id] ?: return
            if (!existant.refuseDefinitivement) {
                entries[id] = existant.copy(refuseDefinitivement = true)
                persisterAtomique(entries)
            }
        }
    }

    fun marquerAbandonne(id: String, maintenant: Instant) {
        synchronized(verrou) {
            entries.entries.removeIf { !it.value.expireA.isAfter(maintenant) }
            val existant = entries[id]
            if (existant != null) {
                if (!existant.abandonne) {
                    entries[id] = existant.copy(abandonne = true)
                    persisterAtomique(entries)
                }
            } else {
                entries[id] = OrdreSuivi(
                    id = id,
                    expireA = maintenant.plusSeconds(LectureStricteProtocole.DUREE_MAX_S + TOLERANCE_S),
                    estOrdre = true,
                    refuseDefinitivement = false,
                    abandonne = true,
                )
                while (entries.size > MAX_ENTREES) {
                    val oldest = entries.keys.firstOrNull() ?: break
                    entries.remove(oldest)
                }
                persisterAtomique(entries)
            }
        }
    }

    fun effacer(): Boolean = synchronized(verrou) {
        entries.clear()
        blocageEcriture = false
        val f = fichier ?: return@synchronized true
        effacerFichiers(f)
    }
}
