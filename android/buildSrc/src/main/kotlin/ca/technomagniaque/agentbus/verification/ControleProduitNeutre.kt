package ca.technomagniaque.agentbus.verification

import java.io.File
import java.nio.charset.Charset
import java.util.Locale
import java.util.zip.ZipFile

/**
 * Scanner du produit neutre (A17, A22).
 *
 * - Lit les mots interdits depuis un fichier externe (`AGENTBUS_MOTS_INTERDITS_FILE`), jamais depuis le dépôt public.
 * - Recherche les séquences d'octets de chaque mot en UTF-8, UTF-16LE et UTF-16BE, sans tenir compte des
 *   majuscules, à **n'importe quel décalage d'octet** (y compris impair).
 * - Exige la présence du fichier non vide pour toute construction signée pour la publication ; sinon émet un
 *   avertissement clair « contrôle non exécuté ».
 */
object ControleProduitNeutre {

    const val ENV_MOTS_INTERDITS_FILE = "AGENTBUS_MOTS_INTERDITS_FILE"

    private val ENCODAGES = listOf(Charsets.UTF_8, Charsets.UTF_16LE, Charsets.UTF_16BE)

    private class MotifOctets(
        val motOriginal: String,
        val encodage: String,
        val etapes: List<List<ByteArray>>,
        val premieresAmorces: Set<Int>,
    ) {
        fun correspondA(bytes: ByteArray, debut: Int): Boolean {
            var idx = debut
            for (variantes in etapes) {
                var trouve = false
                for (v in variantes) {
                    if (idx + v.size <= bytes.size && correspondExact(bytes, idx, v)) {
                        idx += v.size
                        trouve = true
                        break
                    }
                }
                if (!trouve) return false
            }
            return true
        }

        private fun correspondExact(bytes: ByteArray, debut: Int, motif: ByteArray): Boolean {
            for (j in motif.indices) {
                if (bytes[debut + j] != motif[j]) return false
            }
            return true
        }
    }

    fun chargerMotsInterdits(cheminFichier: String?): List<String> {
        if (cheminFichier.isNullOrBlank()) return emptyList()
        val f = File(cheminFichier)
        if (!f.isFile || !f.canRead()) return emptyList()
        return f.readLines(Charsets.UTF_8)
            .map { it.trim() }
            .filter { it.isNotEmpty() && !it.startsWith("#") }
            .distinct()
    }

    fun verifierArchive(archive: File, motsInterdits: List<String>): Map<String, Set<String>> {
        if (!archive.isFile) {
            throw IllegalStateException("A22 : archive introuvable pour vérification : ${archive.absolutePath}")
        }
        val mots = motsInterdits.map { it.trim() }.filter { it.isNotEmpty() }.distinct()
        if (mots.isEmpty()) return emptyMap()

        val motifs = compilerMotifs(mots)
        val canStart = BooleanArray(256)
        val parAmorce = Array(256) { mutableListOf<MotifOctets>() }
        for (m in motifs) {
            for (b in m.premieresAmorces) {
                canStart[b] = true
                parAmorce[b].add(m)
            }
        }
        val motsMinuscules = mots.map { it to it.lowercase(Locale.ROOT) }
        val trouves = linkedMapOf<String, MutableSet<String>>()

        ZipFile(archive).use { zip ->
            val entries = zip.entries()
            while (entries.hasMoreElements()) {
                val entry = entries.nextElement()
                val name = entry.name
                if (entry.isDirectory || name.startsWith("META-INF/") || name.startsWith("BUNDLE-METADATA/")) continue

                val nameLower = name.lowercase(Locale.ROOT)
                for ((orig, lower) in motsMinuscules) {
                    if (lower in nameLower) {
                        trouves.getOrPut(name) { linkedSetOf() }.add(orig)
                    }
                }

                val bytes = zip.getInputStream(entry).use { it.readBytes() }
                for (i in bytes.indices) {
                    val b = bytes[i].toInt() and 0xFF
                    if (!canStart[b]) continue
                    for (motif in parAmorce[b]) {
                        if (motif.correspondA(bytes, i)) {
                            trouves.getOrPut(name) { linkedSetOf() }.add("${motif.motOriginal} (${motif.encodage})")
                        }
                    }
                }
            }
        }
        return trouves
    }

    /**
     * Exécute le contrôle A17/A22 sur [archive] selon le contexte :
     * - si la liste est absente/vide et [estConstructionPublicationSignee] = true -> lève une exception bloquante ;
     * - si la liste est absente/vide sinon -> appelle [logAvertissement] avec « contrôle non exécuté » ;
     * - sinon -> échoue si un mot interdit est détecté dans l'archive.
     */
    fun verifierOuAvertir(
        archive: File,
        label: String,
        cheminFichierMots: String?,
        estConstructionPublicationSignee: Boolean,
        logAvertissement: (String) -> Unit,
    ): Boolean {
        val mots = chargerMotsInterdits(cheminFichierMots)
        if (mots.isEmpty()) {
            if (estConstructionPublicationSignee) {
                throw IllegalStateException(
                    "A22 : contrôle du produit neutre obligatoire pour $label (construction signée pour la publication) — " +
                        "définir $ENV_MOTS_INTERDITS_FILE vers un fichier lisible et non vide."
                )
            }
            logAvertissement("ATTENTION : contrôle du produit neutre non exécuté sur $label ($ENV_MOTS_INTERDITS_FILE absent ou vide).")
            return false
        }
        val trouves = verifierArchive(archive, mots)
        if (trouves.isNotEmpty()) {
            val detail = trouves.entries.joinToString("\n") { (f, toks) -> "  - $f : ${toks.joinToString(", ")}" }
            throw IllegalStateException("A22 : traces interdites détectées dans $label :\n$detail")
        }
        return true
    }

    private fun compilerMotifs(mots: List<String>): List<MotifOctets> = buildList {
        for (mot in mots) {
            for (charset in ENCODAGES) {
                add(compilerMotif(mot, charset))
            }
        }
    }

    private fun compilerMotif(mot: String, charset: Charset): MotifOctets {
        val etapes = mutableListOf<List<ByteArray>>()
        var i = 0
        while (i < mot.length) {
            val cp = mot.codePointAt(i)
            val charCount = Character.charCount(cp)
            val brut = mot.substring(i, i + charCount)
            val variantesStr = linkedSetOf(
                brut,
                brut.lowercase(Locale.ROOT),
                brut.uppercase(Locale.ROOT),
            )
            val variantesBytes = variantesStr
                .map { it.toByteArray(charset) }
                .distinctBy { it.contentHashCode() to it.toList() }
            etapes.add(variantesBytes)
            i += charCount
        }
        val amorces = etapes.firstOrNull()
            ?.mapNotNull { it.firstOrNull()?.let { b -> b.toInt() and 0xFF } }
            ?.toSet()
            ?: emptySet()
        return MotifOctets(mot, charset.name(), etapes, amorces)
    }
}
