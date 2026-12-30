package ca.technomagniaque.agentbus.federation

import ca.technomagniaque.agentbus.bus.CanonicalJson
import ca.technomagniaque.agentbus.mqtt.OrdreEnIncertitude
import java.io.File
import java.io.FileOutputStream
import java.time.Clock
import java.time.Instant

/**
 * Registre persistant des ordres partis ou sur le point de partir sans confirmation (A97).
 *
 * Chaque ordre est écrit avec `fd.sync()` sur disque **avant** l'envoi MQTT afin de bloquer toute
 * double signature après redémarrage ou arrêt brutal de l'application, et de continuer à reconnaître
 * son avis de refus ou son accusé `pris`.
 */
class RegistreOrdresIncertains(
    private val fichier: File? = null,
    private val clock: Clock = Clock.systemUTC(),
) {
    private val verrou = Any()
    private val entries = linkedMapOf<String, Instant>()

    @Volatile
    var avertissementChargement: String? = null
        private set

    private var blocageEcriture = false

    init {
        chargerSiPresent()
    }

    companion object {
        private const val MAX_ORDRES = 200
        const val TOLERANCE_HORLOGE_S = LectureStricteProtocole.TOLERANCE_HORLOGE_S
        const val BLOCAGE_MAX_S = 12L * 60L
        internal const val ID_REGISTRE_ILLISIBLE = "__registre_illisible__"
        private const val MESSAGE_ORDRE_PRECEDENT = "un ordre précédent peut encore arriver"

        fun finBlocage(expireA: Instant, maintenant: Instant): Instant {
            val avecTolerance = expireA.plusSeconds(TOLERANCE_HORLOGE_S)
            val plafond = maintenant.plusSeconds(BLOCAGE_MAX_S)
            return if (avecTolerance.isAfter(plafond)) plafond else avecTolerance
        }

        private fun bornerAuPlafond(fin: Instant, maintenant: Instant): Instant {
            val plafond = maintenant.plusSeconds(BLOCAGE_MAX_S)
            return if (fin.isAfter(plafond)) plafond else fin
        }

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
        val maintenant = clock.instant()
        if (!f.isFile) {
            blocageEcriture = true
            entries[ID_REGISTRE_ILLISIBLE] = maintenant.plusSeconds(BLOCAGE_MAX_S)
            avertissementChargement =
                "Fichier des ordres non confirmés inaccessible (${f.name} n'est pas un fichier) : $MESSAGE_ORDRE_PRECEDENT (signature bloquée pendant 12 minutes)."
            return
        }
        try {
            val brut = f.readText(Charsets.UTF_8)
            val obj = CanonicalJson.parseStrictObject(brut, 512 * 1024)
            val v = (obj["v"] as? Number)?.toLong()
            if (v != 1L) throw IllegalArgumentException("version invalide : $v")
            val raw = obj["ordres"] as? List<*>
                ?: throw IllegalArgumentException("champ 'ordres' invalide")
            val charges = linkedMapOf<String, Instant>()
            var borneAppliquee = false
            for (item in raw) {
                val m = item as? Map<*, *> ?: throw IllegalArgumentException("entrée d'ordre invalide")
                val id = (m["id"] as? String)?.takeIf { it.isNotBlank() }
                    ?: throw IllegalArgumentException("id d'ordre absent")
                val expSec = (m["expire_epoch_sec"] as? Number)?.toLong()
                    ?: throw IllegalArgumentException("expiration d'ordre absente")
                val brutExp = Instant.ofEpochSecond(expSec)
                val expBornee = bornerAuPlafond(brutExp, maintenant)
                if (expBornee != brutExp) borneAppliquee = true
                charges[id] = expBornee
            }
            entries.putAll(charges)
            if (borneAppliquee) {
                runCatching { persisterAtomique(entries) }
            }
            if (entries[ID_REGISTRE_ILLISIBLE]?.isAfter(maintenant) == true) {
                avertissementChargement =
                    "Fichier des ordres non confirmés précédemment illisible : $MESSAGE_ORDRE_PRECEDENT (signature bloquée jusqu'à la fin du délai)."
            }
        } catch (e: Throwable) {
            entries.clear()
            entries[ID_REGISTRE_ILLISIBLE] = maintenant.plusSeconds(BLOCAGE_MAX_S)
            val copie = renommerDeCote(f)
            avertissementChargement = if (copie != null) {
                "Fichier des ordres non confirmés illisible (${e.message ?: e::class.java.simpleName}), conservé sous ${copie.name} : $MESSAGE_ORDRE_PRECEDENT (signature bloquée pendant 12 minutes)."
            } else {
                blocageEcriture = true
                "Fichier des ordres non confirmés illisible (${e.message ?: e::class.java.simpleName}) et conservé sans remplacement : $MESSAGE_ORDRE_PRECEDENT (signature bloquée pendant 12 minutes)."
            }
            if (copie != null) {
                runCatching { persisterAtomique(entries) }
            }
        }
    }

    private fun persisterAtomique(snapshot: Map<String, Instant>) {
        val f = fichier ?: return
        if (blocageEcriture) {
            throw ErreurFederationProtocole(
                "stockage_indisponible",
                avertissementChargement ?: "fichier des ordres non confirmés inaccessible",
            )
        }
        try {
            if (f.isDirectory) {
                throw java.io.IOException("cible est un répertoire : ${f.absolutePath}")
            }
            val parent = f.parentFile
            if (parent != null && !parent.exists() && !parent.mkdirs()) {
                throw java.io.IOException("impossible de créer ${parent.absolutePath}")
            }
            val payload = CanonicalJson.compact(
                linkedMapOf(
                    "v" to 1,
                    "ordres" to snapshot.entries.map { (id, exp) ->
                        linkedMapOf("id" to id, "expire_epoch_sec" to exp.epochSecond)
                    },
                ),
            )
            val tmp = File(parent, "${f.name}.tmp")
            if (tmp.isDirectory) {
                throw java.io.IOException("temporaire invalide : ${tmp.absolutePath}")
            }
            FileOutputStream(tmp).use { out ->
                out.write(payload.toByteArray(Charsets.UTF_8))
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
        } catch (e: ErreurFederationProtocole) {
            throw e
        } catch (e: Exception) {
            throw ErreurFederationProtocole(
                "stockage_indisponible",
                "écriture impossible : ${e.message ?: e::class.java.simpleName}",
            )
        }
    }

    fun actifs(maintenant: Instant): List<OrdreEnIncertitude> = synchronized(verrou) {
        var modifie = entries.entries.removeIf { !it.value.isAfter(maintenant) }
        val plafond = maintenant.plusSeconds(BLOCAGE_MAX_S)
        for ((id, exp) in entries.entries.toList()) {
            if (exp.isAfter(plafond)) {
                entries[id] = plafond
                modifie = true
            }
        }
        if (modifie) {
            runCatching { persisterAtomique(entries) }
        }
        if (ID_REGISTRE_ILLISIBLE !in entries &&
            avertissementChargement?.contains("précédemment illisible") == true
        ) {
            avertissementChargement = null
        }
        entries.entries.map { (id, exp) -> OrdreEnIncertitude(id, exp) }
    }

    fun enregistrer(id: String, expireA: Instant, maintenant: Instant) {
        synchronized(verrou) {
            val snapshot = LinkedHashMap(entries)
            snapshot.entries.removeIf { !it.value.isAfter(maintenant) }
            val plafond = maintenant.plusSeconds(BLOCAGE_MAX_S)
            for ((k, exp) in snapshot.entries.toList()) {
                if (exp.isAfter(plafond)) snapshot[k] = plafond
            }
            snapshot[id] = finBlocage(expireA, maintenant)
            while (snapshot.size > MAX_ORDRES) {
                val oldest = snapshot.keys.firstOrNull() ?: break
                snapshot.remove(oldest)
            }
            persisterAtomique(snapshot)
            entries.clear()
            entries.putAll(snapshot)
        }
    }

    fun retirer(id: String, maintenant: Instant) {
        synchronized(verrou) {
            val expRetires = entries.entries.removeIf { !it.value.isAfter(maintenant) }
            val cibleRetiree = if (id != ID_REGISTRE_ILLISIBLE) entries.remove(id) != null else false
            if (expRetires || cibleRetiree) {
                runCatching { persisterAtomique(entries) }
            }
        }
    }

    fun effacer(): Boolean = synchronized(verrou) {
        entries.clear()
        avertissementChargement = null
        blocageEcriture = false
        val f = fichier ?: return@synchronized true
        effacerFichiers(f)
    }
}
