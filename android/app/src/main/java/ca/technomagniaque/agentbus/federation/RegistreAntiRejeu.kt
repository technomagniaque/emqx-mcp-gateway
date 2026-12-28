package ca.technomagniaque.agentbus.federation

import java.io.File
import java.io.FileOutputStream
import java.time.Instant

/**
 * Registre anti-rejeu persistant sur disque (§ 4, lot 4d-1) :
 * - clé d'anti-rejeu : `<organisation>/<zone_origine>/<id>` ;
 * - conservée jusqu'à `expire + 120 s` (tolérance d'horloge), redémarrage compris ;
 * - écriture atomique par fichier temporaire + renommage pour résister aux coupures.
 */
class RegistreAntiRejeu(
    private val fichierDisque: File? = null,
) {
    private val verrou = Any()
    private val vus = linkedMapOf<String, Long>()

    init {
        if (fichierDisque != null && fichierDisque.isFile) {
            chargerDepuisDisque()
        }
    }

    companion object {
        fun cleRejeu(organisation: String, zoneOrigine: String, id: String): String =
            "$organisation/$zoneOrigine/$id"
    }

    private fun chargerDepuisDisque() {
        val f = fichierDisque ?: return
        val lignes = runCatching { f.readLines(Charsets.UTF_8) }.getOrNull().orEmpty()
        for (ligne in lignes) {
            val sep = ligne.lastIndexOf('\t')
            if (sep <= 0) continue
            val cle = ligne.substring(0, sep)
            val fin = ligne.substring(sep + 1).toLongOrNull() ?: continue
            vus[cle] = fin
        }
    }

    fun marquerInitialPourTest(cle: String, finEpochSec: Long) {
        synchronized(verrou) {
            val snapshot = LinkedHashMap(vus)
            snapshot[cle] = finEpochSec
            persisterSurDisqueSaufErreur(snapshot)
            vus.clear()
            vus.putAll(snapshot)
        }
    }

    fun verifierEtEnregistrer(
        organisation: String,
        zoneOrigine: String,
        id: String,
        expire: Instant,
        maintenant: Instant,
    ) {
        val snapshot = preparerNouvelEtat(organisation, zoneOrigine, id, expire, maintenant)
        synchronized(verrou) {
            persisterSurDisqueSaufErreur(snapshot)
            vus.clear()
            vus.putAll(snapshot)
        }
    }

    internal fun preparerNouvelEtat(
        organisation: String,
        zoneOrigine: String,
        id: String,
        expire: Instant,
        maintenant: Instant,
    ): LinkedHashMap<String, Long> {
        val nowS = maintenant.epochSecond
        val cle = cleRejeu(organisation, zoneOrigine, id)
        val fin = expire.epochSecond + LectureStricteProtocole.TOLERANCE_HORLOGE_S
        return synchronized(verrou) {
            val snapshot = LinkedHashMap(vus)
            purgerExpiresMap(snapshot, nowS)
            if (snapshot.containsKey(cle)) {
                throw ErreurFederationProtocole("rejeu", "message déjà reçu ($cle)")
            }
            snapshot[cle] = fin
            snapshot
        }
    }

    internal fun appliquerSnapshot(snapshot: Map<String, Long>) {
        synchronized(verrou) {
            vus.clear()
            vus.putAll(snapshot)
        }
    }

    internal fun exporterSnapshot(): LinkedHashMap<String, Long> =
        synchronized(verrou) { LinkedHashMap(vus) }

    fun purgerExpires(maintenantEpochSec: Long) {
        synchronized(verrou) {
            purgerExpiresMap(vus, maintenantEpochSec)
        }
    }

    private fun purgerExpiresMap(map: MutableMap<String, Long>, maintenantEpochSec: Long) {
        val it = map.entries.iterator()
        while (it.hasNext()) {
            if (it.next().value < maintenantEpochSec) {
                it.remove()
            }
        }
    }

    fun tailleActuelle(): Int = synchronized(verrou) { vus.size }

    fun effacer() {
        synchronized(verrou) {
            vus.clear()
            fichierDisque?.delete()
        }
    }

    private fun persisterSurDisqueSaufErreur(etat: Map<String, Long>) {
        try {
            persisterSurDisque(etat)
        } catch (e: Exception) {
            throw ErreurFederationProtocole(
                "stockage_indisponible",
                "impossible d'enregistrer l'anti-rejeu sur disque : ${e.message ?: e::class.java.simpleName}",
            )
        }
    }

    private fun persisterSurDisque(etat: Map<String, Long>) {
        val f = fichierDisque ?: return
        val parent = f.parentFile
        if (parent != null && !parent.exists() && !parent.mkdirs()) {
            throw java.io.IOException("impossible de créer ${parent.absolutePath}")
        }
        val tmp = File(parent, "${f.name}.tmp")
        val contenu = buildString {
            for ((cle, fin) in etat) {
                append(cle).append('\t').append(fin).append('\n')
            }
        }
        FileOutputStream(tmp).use { out ->
            out.write(contenu.toByteArray(Charsets.UTF_8))
            out.fd.sync()
        }
        if (!tmp.renameTo(f)) {
            if (f.exists()) f.delete()
            check(tmp.renameTo(f)) { "impossible d'enregistrer le registre anti-rejeu ${f.name}" }
        }
    }
}
