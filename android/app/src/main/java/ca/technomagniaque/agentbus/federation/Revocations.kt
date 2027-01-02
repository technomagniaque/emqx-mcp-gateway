package ca.technomagniaque.agentbus.federation

import ca.technomagniaque.agentbus.bus.CanonicalJson
import java.io.BufferedWriter
import java.io.File
import java.io.FileOutputStream
import java.io.IOException
import java.io.OutputStreamWriter
import java.security.MessageDigest
import java.time.Duration
import java.time.Instant
import java.util.concurrent.CompletableFuture

data class ListeRevocations(
    val organisation: String,
    val mandat: Long,
    val version: Long,
    val emis: Instant,
    val revoques: Set<String>,
    val groupes: Set<String>,
    val pourZone: String?,
    val documentsGardes: Set<String>,
    val listesLevees: Set<String>,
    val empreinte: String,
    val signataire: String = "",
    val garde: Boolean = false,
    val limitee: Boolean = false,
    val ancienne: Boolean = false,
) {
    fun silencieuse(maintenant: Instant): Boolean =
        Duration.between(emis, maintenant) > Revocations.SILENCE_MAX

    fun contenu(): Set<Pair<String, String>> =
        revoques.mapTo(mutableSetOf()) { "certificat" to it }.apply {
            groupes.forEach { add("groupe" to it) }
        }
}

data class JugementRevocations(
    val confiance: ConfianceLocale,
    val retenues: Map<String, ListeRevocations>,
    val ecartees: Map<String, ErreurFederationProtocole>,
)

/**
 * Listes de révocation signées par chaque organisation (§ 2, `revocations.py`).
 *
 * - Une révocation est définitive : ce qu'une liste a écarté le reste même si la suivante ne le redit pas,
 *   et même après l'expiration du certificat signataire (jugé alors à `emis` pour `revoques` et `groupes`).
 * - Jugement déterministe indépendant de l'ordre d'arrivée : secours d'abord (jugés ensemble),
 *   puis contrôleurs, puis sous-contrôleurs.
 */
object Revocations {
    const val MAX_REVOCATIONS = 1024 * 1024
    const val MAX_EMPREINTES = 10_000
    val SILENCE_MAX: Duration = Duration.ofDays(30)
    private val PREFIXE_REVOCATIONS = "agentbus-revocations-v1\n".toByteArray(Charsets.UTF_8)
    private val CLES_ENVELOPPE = setOf("corps", "cert_pem", "sig")
    private val CLES_CORPS_BASE = setOf(
        "v", "organisation", "mandat", "version", "emis",
        "revoques", "groupes", "pour_zone", "documents_gardes",
    )

    private fun sha256Hex(texte: String): String =
        MessageDigest.getInstance("SHA-256").digest(texte.toByteArray(Charsets.UTF_8))
            .joinToString("") { "%02x".format(it) }

    private fun lireListeEmpreintes(valeur: Any?, maxItems: Int, nom: String): Set<String> {
        val raw = valeur as? List<*> ?: LectureStricteProtocole.refus("$nom : liste attendue")
        if (raw.size > maxItems) {
            LectureStricteProtocole.refus("$nom : $maxItems éléments au plus attendus")
        }
        return raw.mapIndexed { i, item ->
            LectureStricteProtocole.empreinteSha256(item, "$nom[$i]")
        }.toSet()
    }

    private fun lireGroupes(valeur: Any?, nom: String): Set<String> {
        val raw = valeur as? List<*> ?: LectureStricteProtocole.refus("$nom : liste attendue")
        if (raw.size > 1000) {
            LectureStricteProtocole.refus("$nom : 1000 éléments au plus attendus")
        }
        return raw.mapIndexed { i, item ->
            if (item == LectureStricteProtocole.PRINCIPAL) {
                LectureStricteProtocole.refus("$nom : le groupe principal ne se révoque pas en bloc", "champ_invalide")
            }
            LectureStricteProtocole.machineOrigine(item, "$nom[$i]")
        }.toSet()
    }

    fun lireCorps(corps: String): ListeRevocations {
        val obj = LectureStricteProtocole.lireObjetJsonStrict(corps, MAX_REVOCATIONS)
        val clesAttendues = if (obj.containsKey("listes_levees")) {
            CLES_CORPS_BASE + "listes_levees"
        } else {
            CLES_CORPS_BASE
        }
        val c = LectureStricteProtocole.exigerChampsExacts(obj, clesAttendues, "révocations")
        LectureStricteProtocole.version1(c["v"], "révocations.v")
        val organisation = LectureStricteProtocole.identifiant(c["organisation"], "révocations.organisation")
        val mandat = LectureStricteProtocole.entierPositif(c["mandat"], "révocations.mandat")
        val version = LectureStricteProtocole.entierPositif(c["version"], "révocations.version")
        val emis = LectureStricteProtocole.dateUtcStrict(c["emis"], "révocations.emis")
        val revoques = lireListeEmpreintes(c["revoques"], MAX_EMPREINTES, "révocations.revoques")
        val groupes = lireGroupes(c["groupes"], "révocations.groupes")
        val pourZone = c["pour_zone"]?.let { LectureStricteProtocole.identifiant(it, "révocations.pour_zone") }
        val documentsGardes = lireListeEmpreintes(c["documents_gardes"], 1000, "révocations.documents_gardes")
        val listesLevees = if (c.containsKey("listes_levees")) {
            lireListeEmpreintes(c["listes_levees"], 1000, "révocations.listes_levees")
        } else emptySet()
        return ListeRevocations(
            organisation = organisation,
            mandat = mandat,
            version = version,
            emis = emis,
            revoques = revoques,
            groupes = groupes,
            pourZone = pourZone,
            documentsGardes = documentsGardes,
            listesLevees = listesLevees,
            empreinte = sha256Hex(corps),
        )
    }

    fun lireSansVerifier(brut: String): ListeRevocations {
        val env = LectureStricteProtocole.exigerChampsExacts(
            LectureStricteProtocole.lireObjetJsonStrict(brut, MAX_REVOCATIONS),
            CLES_ENVELOPPE,
            "liste de révocation",
        )
        val corps = LectureStricteProtocole.chaine(env["corps"], MAX_REVOCATIONS, "liste de révocation.corps")
        return lireCorps(corps)
    }

    fun verifier(brut: String, confiance: ConfianceLocale, maintenant: Instant): ListeRevocations {
        val env = LectureStricteProtocole.exigerChampsExacts(
            LectureStricteProtocole.lireObjetJsonStrict(brut, MAX_REVOCATIONS),
            CLES_ENVELOPPE,
            "liste de révocation",
        )
        val corps = LectureStricteProtocole.chaine(env["corps"], MAX_REVOCATIONS, "liste de révocation.corps")
        val certPem = LectureStricteProtocole.chaine(env["cert_pem"], LectureStricteProtocole.MAX_CERT_PEM, "liste de révocation.cert_pem")
        val sig = LectureStricteProtocole.base64Strict(env["sig"], LectureStricteProtocole.MAX_SIGNATURE, "liste de révocation.sig")

        var liste = lireCorps(corps)
        var expire = false
        val cert = try {
            confiance.verifierCertificat(certPem, liste.organisation, maintenant, document = liste.empreinte)
        } catch (e: ErreurFederationProtocole) {
            if (e.code != "certificat_expire" || liste.emis.isAfter(maintenant)) throw e
            expire = true
            confiance.verifierCertificat(certPem, liste.organisation, liste.emis, document = liste.empreinte)
        }

        if (!confiance.revoquePour(cert, liste.pourZone, liste.mandat)) {
            LectureStricteProtocole.refus("ce signataire ne publie pas cette liste", "revocations_non_signees")
        }
        if (expire) {
            liste = liste.copy(documentsGardes = emptySet(), listesLevees = emptySet())
        }
        if (liste.groupes.isNotEmpty() && liste.pourZone == null && cert.membre.type == TypeMembre.SOUSCONTROLEUR) {
            LectureStricteProtocole.refus("un sous-contrôleur ne révoque aucun groupe", "revocations_non_signees")
        }
        if (liste.documentsGardes.isNotEmpty() && !confiance.gardeDesDocuments(cert, liste.pourZone, liste.mandat)) {
            LectureStricteProtocole.refus("un sous-contrôleur ne garde aucun document", "revocations_non_signees")
        }
        if (liste.listesLevees.isNotEmpty() && (liste.pourZone == null || cert.membre.type != TypeMembre.CONTROLEUR)) {
            LectureStricteProtocole.refus("seul le principal lève la liste d'un intérimaire", "revocations_non_signees")
        }
        ConfianceLocale.verifierSignatureEcdsa(cert.clePublique, sig, PREFIXE_REVOCATIONS + corps.toByteArray(Charsets.UTF_8))
        LectureStricteProtocole.controlerDates(liste.emis, maintenant, liste.version, liste.mandat)
        return liste.copy(signataire = cert.cn, garde = cert.garde)
    }

    private data class CleGroupeAcquise(
        val organisation: String,
        val signataire: String,
        val pourZone: String?,
        val agit: Boolean,
    )

    private fun acquises(
        listes: Iterable<ListeRevocations>,
        agit: (ListeRevocations) -> Boolean,
    ): List<ListeRevocations> {
        val groupes = linkedMapOf<CleGroupeAcquise, MutableList<ListeRevocations>>()
        for (x in listes) {
            val cle = CleGroupeAcquise(x.organisation, x.signataire, x.pourZone, agit(x))
            groupes.getOrPut(cle) { mutableListOf() }.add(x)
        }
        val out = mutableListOf<ListeRevocations>()
        for (xs in groupes.values) {
            xs.sortWith(compareByDescending<ListeRevocations> { it.mandat }.thenByDescending { it.version })
            val plusRecente = xs.first()
            out += plusRecente
            val dejaDit = plusRecente.contenu()
            for (x in xs.drop(1)) {
                val reste = x.contenu() - dejaDit
                if (reste.isNotEmpty()) {
                    out += x.copy(
                        revoques = reste.filter { it.first == "certificat" }.mapTo(mutableSetOf()) { it.second },
                        groupes = reste.filter { it.first == "groupe" }.mapTo(mutableSetOf()) { it.second },
                        documentsGardes = plusRecente.documentsGardes,
                        listesLevees = emptySet(),
                        ancienne = true,
                    )
                }
            }
        }
        return out
    }

    private fun appliquerListes(
        base: ConfianceLocale,
        listes: Iterable<ListeRevocations>,
        agit: (ListeRevocations) -> Boolean,
    ): ConfianceLocale {
        var conf = base
        for (x in acquises(listes, agit)) {
            val lieu = if (x.ancienne) "${x.pourZone}/${x.empreinte}" else x.pourZone
            conf = conf.avecRevocations(
                organisation = x.organisation,
                signataire = x.signataire,
                revoques = x.revoques,
                groupes = x.groupes,
                gardes = x.documentsGardes,
                pourZone = lieu,
                agit = agit(x),
                limitee = x.limitee,
            )
        }
        return conf
    }

    fun juger(
        confiance: ConfianceLocale,
        documents: Iterable<String>,
        maintenant: Instant,
    ): JugementRevocations {
        var conf = confiance
        var restants = documents.distinct()
        val raisons = linkedMapOf<String, ErreurFederationProtocole>()
        val toutes = linkedMapOf<String, ListeRevocations>()

        fun lire(textes: List<String>, c: ConfianceLocale, type: TypeMembre): LinkedHashMap<String, ListeRevocations> {
            val lues = linkedMapOf<String, ListeRevocations>()
            for (brut in textes) {
                val liste = try {
                    verifier(brut, c, maintenant)
                } catch (e: ErreurFederationProtocole) {
                    raisons[brut] = e
                    continue
                }
                val typeEffectif = if (liste.pourZone != null) TypeMembre.CONTROLEUR else {
                    LectureStricteProtocole.lireCnMembre(liste.signataire).type
                }
                if (typeEffectif == type) {
                    lues[brut] = liste
                }
            }
            return lues
        }

        for (type in listOf(TypeMembre.ADMIN, TypeMembre.CONTROLEUR, TypeMembre.SOUSCONTROLEUR)) {
            var retenues = lire(restants, conf, type)
            restants = restants.filter { it !in retenues }
            if (type == TypeMembre.ADMIN) {
                val lues = retenues
                retenues = lire(lues.keys.toList(), appliquerListes(conf, lues.values) { true }, type)
                val actives = retenues.values.mapTo(mutableSetOf()) { it.empreinte }
                conf = appliquerListes(conf, lues.values) { it.empreinte in actives }
                restants = restants + lues.keys.filter { it !in retenues }
            } else {
                conf = appliquerListes(conf, retenues.values) { true }
            }
            toutes.putAll(retenues)
        }
        val ecartees = linkedMapOf<String, ErreurFederationProtocole>()
        for (b in restants) {
            raisons[b]?.let { ecartees[b] = it }
        }
        return JugementRevocations(conf, toutes, ecartees)
    }

    fun appliquer(
        confiance: ConfianceLocale,
        documents: Iterable<String>,
        maintenant: Instant,
    ): Pair<ConfianceLocale, Map<String, ErreurFederationProtocole>> {
        val j = juger(confiance, documents, maintenant)
        return j.confiance to j.ecartees
    }
}

/**
 * Magasin persistant des listes de révocation retenues sur disque (`agentbus-revocations.json`),
 * survivant au redémarrage de l'application et gardant la date de la dernière liste reçue (§ 2).
 */
class MagasinRevocations(
    private val fichier: File? = null,
    private val maxTailleFichierOctets: Int = MAX_TAILLE_FICHIER_OCTETS,
    private val chargerAsynchrone: Boolean = false,
) {
    private val verrou = Any()
    private val documents = linkedMapOf<String, String>()
    private val pannes = linkedMapOf<String, PaireRevocationPanne>()
    private var derniereEmission: Instant? = null
    private var derniereReception: Instant? = null
    private val chargementPret = CompletableFuture<Unit>()

    val chargeeDeFaconSynchrone: Boolean
        get() = !chargerAsynchrone

    @Volatile
    var fichierAbime: Boolean = false
        private set

    @Volatile
    var avertissementChargement: String? = null
        private set

    private var blocageEcritureSurAbime = false
    private var ecritureEnAttente = false

    init {
        if (chargerAsynchrone) {
            Thread({
                try {
                    chargerSiPresent()
                } finally {
                    chargementPret.complete(Unit)
                }
            }, "agentbus-charger-revocations").apply { isDaemon = true }.start()
        } else {
            try {
                chargerSiPresent()
            } finally {
                chargementPret.complete(Unit)
            }
        }
    }

    fun attendreChargement() {
        chargementPret.get()
    }

    companion object {
        private const val MAX_ANCIENNES = 16
        const val MAX_TAILLE_FICHIER_OCTETS = 12 * 1024 * 1024
        private val TYPES_ECARTES = setOf("certificat_revoque", "groupe_revoque")

        private fun fichierAlerte(fichier: File): File =
            File(fichier.parentFile, "${fichier.name}.alerte")

        fun effacerFichiers(fichier: File): Boolean {
            val okTmp = File(fichier.parentFile, "${fichier.name}.tmp").let { !it.exists() || it.delete() }
            val okAlerte = fichierAlerte(fichier).let { !it.exists() || it.delete() }
            val okAlerteTmp = File(fichier.parentFile, "${fichier.name}.alerte.tmp").let { !it.exists() || it.delete() }
            val okPrincipal = !fichier.exists() || fichier.delete()
            val okCopies = fichier.parentFile
                ?.listFiles { _, name -> name.startsWith("${fichier.name}.illisible-") }
                ?.all { it.delete() } ?: true
            return okTmp && okAlerte && okAlerteTmp && okPrincipal && okCopies
        }
    }

    private fun cleDocument(liste: ListeRevocations): String =
        "revocations/${liste.organisation}/${liste.signataire}/${liste.pourZone ?: ""}"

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

    private fun persisterAlerteDisque(f: File, message: String) {
        val parent = f.parentFile
        if (parent != null && !parent.exists()) parent.mkdirs()
        val cible = fichierAlerte(f)
        val tmp = File(parent, "${cible.name}.tmp")
        runCatching {
            FileOutputStream(tmp).use { out ->
                out.write(message.toByteArray(Charsets.UTF_8))
                out.fd.sync()
            }
            if (!tmp.renameTo(cible)) {
                cible.delete()
                tmp.renameTo(cible)
            }
        }
    }

    private fun effacerAlerteDisque(f: File) {
        runCatching {
            File(f.parentFile, "${fichierAlerte(f).name}.tmp").delete()
            fichierAlerte(f).delete()
        }
    }

    private fun chargerSiPresent() {
        val f = fichier ?: return
        val alerte = fichierAlerte(f)
        if (!f.exists()) {
            if (alerte.isFile) {
                val msg = runCatching { alerte.readText(Charsets.UTF_8).trim() }.getOrNull()
                    ?.takeIf { it.isNotEmpty() }
                    ?: "Fichier des révocations abîmé : les révocations précédentes ne sont plus garanties."
                fichierAbime = true
                avertissementChargement = msg
            }
            return
        }
        if (!f.isFile) {
            val msg = "Fichier des révocations inaccessible (${f.name} n'est pas un fichier) : les révocations précédentes ne sont plus garanties."
            fichierAbime = true
            blocageEcritureSurAbime = true
            avertissementChargement = msg
            persisterAlerteDisque(f, msg)
            return
        }
        try {
            if (f.length() > maxTailleFichierOctets.toLong()) {
                throw IllegalArgumentException("fichier des révocations trop volumineux (${f.length()} octets)")
            }
            val brut = f.readText(Charsets.UTF_8)
            val obj = CanonicalJson.parseStrictObject(brut, maxTailleFichierOctets)
            val v = (obj["v"] as? Number)?.toLong()
            if (v != 1L) throw IllegalArgumentException("version de révocations invalide : $v")
            val docsRaw = obj["documents"] as? Map<*, *>
                ?: throw IllegalArgumentException("champ 'documents' invalide")
            val docsCharges = linkedMapOf<String, String>()
            for ((k, valeur) in docsRaw) {
                if (k !is String || valeur !is String) {
                    throw IllegalArgumentException("entrée 'documents' invalide")
                }
                docsCharges[k] = valeur
            }
            val emis = (obj["derniere_emission"] as? String)?.takeIf { it.isNotEmpty() }?.let {
                Instant.parse(it)
            }
            val recep = (obj["derniere_reception"] as? String)?.takeIf { it.isNotEmpty() }?.let {
                Instant.parse(it)
            }
            val pannesCharges = if (obj.containsKey("pannes")) {
                RelaisPanne.deserialiserDepuisStockage(obj["pannes"])
            } else {
                linkedMapOf()
            }
            synchronized(verrou) {
                documents.putAll(docsCharges)
                pannes.putAll(pannesCharges)
                derniereEmission = emis
                derniereReception = recep
            }
            if (alerte.isFile) {
                val msg = runCatching { alerte.readText(Charsets.UTF_8).trim() }.getOrNull()
                    ?.takeIf { it.isNotEmpty() }
                    ?: "Fichier des révocations précédemment abîmé : en attente de listes valides de la passerelle."
                fichierAbime = true
                avertissementChargement = msg
            } else {
                fichierAbime = false
                avertissementChargement = null
            }
        } catch (_: OutOfMemoryError) {
            // A112 : ne jamais mettre de côté un fichier sain sur manque de mémoire.
            synchronized(verrou) {
                documents.clear()
                pannes.clear()
                derniereEmission = null
                derniereReception = null
            }
            fichierAbime = true
            blocageEcritureSurAbime = true
            avertissementChargement =
                "Mémoire insuffisante pour relire les révocations locales : le fichier sain est conservé intact."
        } catch (io: IOException) {
            // A112 : une erreur de lecture passagère ne doit pas renommer ni remplacer un fichier sain.
            synchronized(verrou) {
                documents.clear()
                pannes.clear()
                derniereEmission = null
                derniereReception = null
            }
            fichierAbime = true
            blocageEcritureSurAbime = true
            avertissementChargement =
                "Révocations locales temporairement inaccessibles (${io.message ?: io::class.java.simpleName}) : fichier sain conservé intact."
        } catch (e: Exception) {
            synchronized(verrou) {
                documents.clear()
                pannes.clear()
                derniereEmission = null
                derniereReception = null
            }
            fichierAbime = true
            val copie = renommerDeCote(f)
            val msg = if (copie != null) {
                "Fichier des révocations abîmé (${e.message ?: e::class.java.simpleName}), conservé sous ${copie.name} : les révocations précédentes ne sont plus garanties."
            } else {
                blocageEcritureSurAbime = true
                "Fichier des révocations abîmé (${e.message ?: e::class.java.simpleName}) et conservé sans remplacement : les révocations précédentes ne sont plus garanties."
            }
            avertissementChargement = msg
            persisterAlerteDisque(f, msg)
        }
    }

    private fun tailleJsonEntreeDoc(cle: String, valeur: String): Int =
        CanonicalJson.compact(cle).toByteArray(Charsets.UTF_8).size +
            1 +
            CanonicalJson.compact(valeur).toByteArray(Charsets.UTF_8).size +
            1

    private fun tailleJsonEntreePanne(cle: String, paire: PaireRevocationPanne): Int =
        CanonicalJson.compact(cle).toByteArray(Charsets.UTF_8).size +
            CanonicalJson.compact(paire.acte).toByteArray(Charsets.UTF_8).size +
            CanonicalJson.compact(paire.liste).toByteArray(Charsets.UTF_8).size +
            32

    private fun calculerTailleBaseJson(
        docs: Map<String, String>,
        pannesMap: Map<String, PaireRevocationPanne>,
    ): Int {
        var total = 128
        docs.forEach { (k, v) -> total += tailleJsonEntreeDoc(k, v) }
        pannesMap.forEach { (k, p) -> total += tailleJsonEntreePanne(k, p) }
        return total
    }

    private fun encoderChargeOctets(
        docs: Map<String, String>,
        emis: Instant?,
        recep: Instant?,
        pannesMap: Map<String, PaireRevocationPanne> = emptyMap(),
    ): ByteArray {
        val m = linkedMapOf<String, Any?>(
            "v" to 1,
            "documents" to docs,
            "derniere_emission" to (emis?.let { LectureStricteProtocole.ecrireDateUtc(it) } ?: ""),
            "derniere_reception" to (recep?.let { LectureStricteProtocole.ecrireDateUtc(it) } ?: ""),
        )
        if (pannesMap.isNotEmpty()) {
            m["pannes"] = RelaisPanne.serialiserPourStockage(pannesMap)
        }
        return CanonicalJson.compact(m).toByteArray(Charsets.UTF_8)
    }

    private fun sauvegarderAtomique() {
        val f = fichier ?: return
        if (blocageEcritureSurAbime) {
            throw ErreurFederationProtocole(
                "stockage_indisponible",
                avertissementChargement ?: "fichier des révocations inaccessible",
            )
        }
        val parent = f.parentFile
        if (parent != null && !parent.exists() && !parent.mkdirs()) {
            throw IOException("impossible de créer ${parent.absolutePath}")
        }
        val tailleEstimee = calculerTailleBaseJson(documents, pannes)
        if (tailleEstimee > maxTailleFichierOctets) {
            throw ErreurFederationProtocole(
                "trop_de_listes",
                "taille maximale des révocations dépassée ($tailleEstimee > $maxTailleFichierOctets octets)",
            )
        }
        val tmp = File(parent, "${f.name}.tmp")
        FileOutputStream(tmp).use { out ->
            val w = BufferedWriter(OutputStreamWriter(out, Charsets.UTF_8))
            val emisStr = derniereEmission?.let { LectureStricteProtocole.ecrireDateUtc(it) } ?: ""
            val recepStr = derniereReception?.let { LectureStricteProtocole.ecrireDateUtc(it) } ?: ""
            w.write("{\"derniere_emission\":")
            w.write(CanonicalJson.compact(emisStr))
            w.write(",\"derniere_reception\":")
            w.write(CanonicalJson.compact(recepStr))
            w.write(",\"documents\":{")
            var firstDoc = true
            for ((k, v) in documents.entries.sortedBy { it.key }) {
                if (!firstDoc) w.write(",")
                firstDoc = false
                w.write(CanonicalJson.compact(k))
                w.write(":")
                w.write(CanonicalJson.compact(v))
            }
            w.write("}")
            if (pannes.isNotEmpty()) {
                w.write(",\"pannes\":{")
                var firstPanne = true
                for ((k, p) in pannes.entries.sortedBy { it.key }) {
                    if (!firstPanne) w.write(",")
                    firstPanne = false
                    w.write(CanonicalJson.compact(k))
                    w.write(":{\"acte\":")
                    w.write(CanonicalJson.compact(p.acte))
                    w.write(",\"liste\":")
                    w.write(CanonicalJson.compact(p.liste))
                    w.write("}")
                }
                w.write("}")
            }
            w.write(",\"v\":1}")
            w.flush()
            out.fd.sync()
        }
        if (tmp.length() > maxTailleFichierOctets.toLong()) {
            tmp.delete()
            throw ErreurFederationProtocole(
                "trop_de_listes",
                "taille maximale des révocations dépassée (${tmp.length()} > $maxTailleFichierOctets octets)",
            )
        }
        if (!tmp.renameTo(f)) {
            if (f.exists() && (!f.isFile || !f.delete())) {
                throw IOException("impossible de remplacer ${f.name}")
            }
            check(tmp.renameTo(f)) { "écriture atomique de ${f.name} impossible" }
        }
    }

    fun documentsGardes(): List<String> {
        attendreChargement()
        return synchronized(verrou) { documents.values.toList() }
    }

    fun derniereEmission(): Instant? {
        attendreChargement()
        return synchronized(verrou) { derniereEmission }
    }

    fun appliquerSur(base: ConfianceLocale, maintenant: Instant = Instant.now()): ConfianceLocale {
        attendreChargement()
        val (docs, pannesCopy) = synchronized(verrou) { documents.values.toList() to pannes.values.toList() }
        val apresDocs = if (docs.isEmpty()) base else Revocations.appliquer(base, docs, maintenant).first
        return if (pannesCopy.isEmpty()) apresDocs else RelaisPanne.appliquer(apresDocs, pannesCopy, maintenant).first
    }

    fun recevoir(
        brut: String,
        base: ConfianceLocale,
        maintenant: Instant = Instant.now(),
    ): ConfianceLocale {
        val res = recevoirLot(listOf(brut), base, maintenant)
        res.ecartees[brut]?.let { throw it }
        return res.confiance
    }

    data class ResultatLotRevocations(
        val confiance: ConfianceLocale,
        val retenues: List<ListeRevocations>,
        val ecartees: Map<String, ErreurFederationProtocole>,
        val erreurEcriture: String? = null,
    )

    fun aEcritureEnAttenteOuBloquee(): Boolean {
        attendreChargement()
        return synchronized(verrou) { ecritureEnAttente || blocageEcritureSurAbime }
    }

    /**
     * A117 : si le fichier local était bloqué (inaccessible, non renommable ou hors mémoire),
     * retenter une lecture / mise de côté avant de déclarer le stockage encore indisponible.
     */
    private fun tenterDeblocageSurDisque() {
        val f = fichier
        if (f == null) {
            blocageEcritureSurAbime = false
            return
        }
        if (!f.exists()) {
            blocageEcritureSurAbime = false
            return
        }
        if (!f.isFile) return
        blocageEcritureSurAbime = false
        chargerSiPresent()
    }

    fun recevoirLot(
        bruts: Iterable<String>,
        base: ConfianceLocale,
        maintenant: Instant = Instant.now(),
        brutsDePanne: Iterable<PaireRevocationPanne> = emptyList(),
    ): ResultatLotRevocations {
        attendreChargement()
        return synchronized(verrou) {
            if (blocageEcritureSurAbime) {
                tenterDeblocageSurDisque()
            }
            val nouveaux = bruts.distinct()
            val nouvellesPannes = brutsDePanne.distinct()
            if (nouveaux.isEmpty() && nouvellesPannes.isEmpty() && !ecritureEnAttente) {
                return@synchronized ResultatLotRevocations(appliquerSur(base, maintenant), emptyList(), emptyMap())
            }
            val candidats = (documents.values.toList() + nouveaux).distinct()
            val j = Revocations.juger(base, candidats, maintenant)
            val ecarteesTotales = LinkedHashMap<String, ErreurFederationProtocole>(j.ecartees)
            val apres = LinkedHashMap(documents)
            val retenuesAcceptees = mutableListOf<ListeRevocations>()

            val nouvellesRetenues = LinkedHashMap<String, ListeRevocations>()
            for (doc in nouveaux) {
                j.retenues[doc]?.let { nouvellesRetenues[doc] = it }
            }
            for (doc in nouveaux) {
                if (doc in nouvellesRetenues || doc !in j.ecartees) continue
                val lu = try {
                    Revocations.verifier(doc, base, maintenant)
                } catch (_: ErreurFederationProtocole) {
                    null
                }
                if (lu != null && LectureStricteProtocole.lireCnMembre(lu.signataire).type == TypeMembre.ADMIN) {
                    nouvellesRetenues[doc] = lu
                    ecarteesTotales.remove(doc)
                }
            }

            val ordonnees = j.retenues.keys.filter { it in nouvellesRetenues } +
                nouvellesRetenues.keys.filter { it !in j.retenues }

            var tailleEstimee = calculerTailleBaseJson(apres, pannes)
            val taillesDocs = apres.mapValues { (k, v) -> tailleJsonEntreeDoc(k, v) }.toMutableMap()

            var emisMax = derniereEmission
            var modifie = false
            for (doc in ordonnees) {
                val liste = nouvellesRetenues.getValue(doc)
                val copieApres = LinkedHashMap(apres)
                try {
                    appliquerDocumentSur(doc, liste, j.ecartees, copieApres)
                    val candidatEmisMax = if (emisMax == null || liste.emis.isAfter(emisMax)) liste.emis else emisMax
                    var nouvelleTaille = tailleEstimee
                    for ((k, _) in apres) {
                        if (k !in copieApres) {
                            nouvelleTaille -= taillesDocs.getValue(k)
                        }
                    }
                    val nouveauxTailles = mutableMapOf<String, Int>()
                    for ((k, v) in copieApres) {
                        if (apres[k] !== v) {
                            val t = tailleJsonEntreeDoc(k, v)
                            nouvelleTaille += t - (taillesDocs[k] ?: 0)
                            nouveauxTailles[k] = t
                        }
                    }
                    if (nouvelleTaille > maxTailleFichierOctets) {
                        LectureStricteProtocole.refus(
                            "taille maximale des révocations dépassée ($nouvelleTaille > $maxTailleFichierOctets octets)",
                            "trop_de_listes",
                        )
                    }
                    apres.clear()
                    apres.putAll(copieApres)
                    apres.keys.forEach { k -> if (k !in copieApres) taillesDocs.remove(k) }
                    taillesDocs.keys.retainAll(apres.keys)
                    taillesDocs.putAll(nouveauxTailles)
                    tailleEstimee = nouvelleTaille
                    retenuesAcceptees += liste
                    modifie = true
                    emisMax = candidatEmisMax
                } catch (e: ErreurFederationProtocole) {
                    ecarteesTotales[doc] = e
                }
            }

            if (modifie) {
                documents.clear()
                documents.putAll(apres)
                derniereEmission = emisMax
                derniereReception = maintenant
                ecritureEnAttente = true
            }
            val confNormale = Revocations.appliquer(base, documents.values, maintenant).first
            val pannesApres = LinkedHashMap(pannes)
            var modifiePannes = false
            for (paire in nouvellesPannes) {
                try {
                    val liste = RelaisPanne.verifierPaire(paire, confNormale, maintenant)
                    val cle = RelaisPanne.clePaire(liste)
                    val candidatEmisMax = if (emisMax == null || liste.emis.isAfter(emisMax)) liste.emis else emisMax
                    val ancienTaille = pannesApres[cle]?.let { tailleJsonEntreePanne(cle, it) } ?: 0
                    val nouvTaille = tailleJsonEntreePanne(cle, paire)
                    val nouvelleTaille = tailleEstimee + nouvTaille - ancienTaille
                    if (nouvelleTaille > maxTailleFichierOctets) {
                        LectureStricteProtocole.refus(
                            "taille maximale des révocations dépassée ($nouvelleTaille > $maxTailleFichierOctets octets)",
                            "trop_de_listes",
                        )
                    }
                    if (pannesApres[cle] != paire) {
                        pannesApres[cle] = paire
                        tailleEstimee = nouvelleTaille
                        modifiePannes = true
                        retenuesAcceptees += liste
                        emisMax = candidatEmisMax
                    }
                } catch (e: ErreurFederationProtocole) {
                    ecarteesTotales[paire.liste] = e
                }
            }
            if (modifiePannes) {
                pannes.clear()
                pannes.putAll(pannesApres)
                derniereEmission = emisMax
                derniereReception = maintenant
                ecritureEnAttente = true
            }
            // A99 : appliquer toujours la confiance en mémoire d'abord ; en cas d'échec disque,
            // signaler l'erreur sans masquer la confiance et retenter au lot suivant.
            val confFinale = if (pannes.isEmpty()) confNormale else RelaisPanne.appliquer(confNormale, pannes.values, maintenant).first
            var erreurEcriture: String? = null
            if (modifie || modifiePannes || ecritureEnAttente) {
                try {
                    sauvegarderAtomique()
                    ecritureEnAttente = false
                } catch (e: Throwable) {
                    erreurEcriture =
                        "écriture des révocations sur disque impossible (${e.message ?: e::class.java.simpleName})"
                }
            }
            // A101 & A113 : lever l'alerte uniquement si toutes les nouvelles listes du lot sont valides (et écrites).
            val aucuneNouvelleEcartee = nouveaux.none { it in ecarteesTotales } &&
                nouvellesPannes.none { it.liste in ecarteesTotales }
            if (fichierAbime && retenuesAcceptees.isNotEmpty() && aucuneNouvelleEcartee && erreurEcriture == null) {
                fichierAbime = false
                avertissementChargement = null
                fichier?.let(::effacerAlerteDisque)
            }
            ResultatLotRevocations(confFinale, retenuesAcceptees, ecarteesTotales, erreurEcriture)
        }
    }

    private fun appliquerDocumentSur(
        brut: String,
        liste: ListeRevocations,
        ecarteesJugement: Map<String, ErreurFederationProtocole>,
        apres: LinkedHashMap<String, String>,
    ) {
        val docCle = cleDocument(liste)
        val prefixe = "$docCle:ancienne:"
        val gardeActuel = apres[docCle]
        val derniere = gardeActuel?.let { Revocations.lireSansVerifier(it) }
        val revoqueParSecours = ecarteesJugement[gardeActuel]?.code in TYPES_ECARTES

        if (derniere != null &&
            (liste.mandat < derniere.mandat || (liste.mandat == derniere.mandat && liste.version < derniere.version)) &&
            !(liste.garde && revoqueParSecours)
        ) {
            if (!derniere.contenu().containsAll(liste.contenu())) {
                val cleAncienne = "$prefixe${liste.empreinte}"
                if (cleAncienne !in apres) {
                    val nbAnciennes = apres.keys.count { it.startsWith(prefixe) }
                    if (nbAnciennes >= MAX_ANCIENNES) {
                        LectureStricteProtocole.refus(
                            "la dernière liste de ce signataire doit d'abord redire tout ce qu'il a révoqué",
                            "trop_de_listes",
                        )
                    }
                    apres[cleAncienne] = brut
                }
            }
        } else {
            // Contrôler d'abord l'absence de contradiction et la limite d'anciennes avant de modifier quoi que ce soit.
            if (derniere != null && liste.mandat == derniere.mandat && liste.version == derniere.version &&
                liste.empreinte != derniere.empreinte && !(liste.garde && revoqueParSecours)
            ) {
                LectureStricteProtocole.refus("deux listes différentes portent la même version", "document_contradictoire")
            }
            val nouveau = liste.contenu()
            val reprises = apres.entries
                .filter { (k, v) -> k.startsWith(prefixe) && nouveau.containsAll(Revocations.lireSansVerifier(v).contenu()) }
                .map { it.key }
            val cleAncienneDerniere = if (derniere != null && !nouveau.containsAll(derniere.contenu())) {
                "$prefixe${derniere.empreinte}"
            } else {
                null
            }
            val ajoutAncienne = cleAncienneDerniere != null && (cleAncienneDerniere !in apres || cleAncienneDerniere in reprises)
            val nbAnciennesApres = apres.keys.count { it.startsWith(prefixe) && it !in reprises } + if (ajoutAncienne) 1 else 0
            if (nbAnciennesApres > MAX_ANCIENNES) {
                LectureStricteProtocole.refus(
                    "cette liste doit redire tout ce que ce signataire a déjà révoqué",
                    "trop_de_listes",
                )
            }
            reprises.forEach { apres.remove(it) }
            if (gardeActuel != null && cleAncienneDerniere != null && cleAncienneDerniere !in apres) {
                apres[cleAncienneDerniere] = gardeActuel
            }
            apres[docCle] = brut
        }
    }

    fun effacer(): Boolean {
        attendreChargement()
        return synchronized(verrou) {
            documents.clear()
            pannes.clear()
            derniereEmission = null
            derniereReception = null
            fichierAbime = false
            avertissementChargement = null
            blocageEcritureSurAbime = false
            ecritureEnAttente = false
            val f = fichier ?: return@synchronized true
            effacerFichiers(f)
        }
    }
}
