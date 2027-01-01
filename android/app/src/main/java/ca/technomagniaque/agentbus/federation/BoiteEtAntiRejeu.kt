package ca.technomagniaque.agentbus.federation

import ca.technomagniaque.agentbus.bus.BusMessage
import ca.technomagniaque.agentbus.bus.CanonicalJson
import java.io.BufferedWriter
import java.io.File
import java.io.FileOutputStream
import java.io.IOException
import java.io.OutputStreamWriter
import java.time.Clock
import java.time.Instant
import java.util.concurrent.CompletableFuture

/**
 * Magasin persistant de la boîte de réception (bornée en octets et gardant `donnees` en texte)
 * et du registre anti-rejeu conservé dans un fichier à part, écrit **après** la boîte.
 */
class BoiteEtAntiRejeu(
    private val fichierDisque: File? = null,
    private val maxMessages: Int = 200,
    private val maxTotalOctets: Int = MAX_TOTAL_OCTETS_DEFAUT,
    private val chargerAsynchrone: Boolean = false,
    private val clock: Clock = Clock.systemUTC(),
    private val onChargeTerminee: ((List<BusMessage>, String?) -> Unit)? = null,
) {
    companion object {
        const val MAX_TOTAL_OCTETS_DEFAUT = 4 * 1024 * 1024
        const val FENETRE_DOUBLON_POSSIBLE_S = 12L * 60L
        private const val MAX_PROFONDEUR_FICHIER = 32
        private const val SURCOUT_METADONNEES_OCTETS = 512

        private fun fichierRejeuPour(boite: File): File =
            File(boite.parentFile, "${boite.name}.rejeu")

        private fun fichierRejeuPerduPour(boite: File): File =
            File(boite.parentFile, "${boite.name}.rejeu.perdu")

        fun effacerFichiers(boite: File): Boolean {
            val parent = boite.parentFile
            val cibles = listOf(
                boite,
                File(parent, "${boite.name}.tmp"),
                fichierRejeuPour(boite),
                File(parent, "${boite.name}.rejeu.tmp"),
                fichierRejeuPerduPour(boite),
                File(parent, "${boite.name}.rejeu.perdu.tmp"),
            )
            var ok = cibles.all { !it.exists() || it.delete() }
            parent?.listFiles { _, name ->
                name.startsWith("${boite.name}.illisible-") || name.startsWith("${boite.name}.rejeu.illisible-")
            }?.forEach { if (!it.delete()) ok = false }
            return ok
        }
    }

    private val verrou = Any()
    private val fichierRejeu: File? = fichierDisque?.let(::fichierRejeuPour)
    val chargeeDeFaconSynchrone: Boolean
        get() = !chargerAsynchrone
    val registre: RegistreAntiRejeu = if (chargerAsynchrone) {
        RegistreAntiRejeu(null)
    } else {
        chargerRegistreInitial()
    }
    private var registreActif: RegistreAntiRejeu = registre
    private val messagesEnMemoire = ArrayDeque<BusMessage>()
    private val chargementPret = CompletableFuture<Unit>()
    private var rejeuPerduJusqua: Instant? = null

    @Volatile
    var avertissementChargement: String? = null
        private set

    private var blocageRemplacementFichier = false

    init {
        if (chargerAsynchrone) {
            Thread({
                try {
                    chargerInitialComplet()
                } finally {
                    chargementPret.complete(Unit)
                    onChargeTerminee?.invoke(messages(), avertissementChargement)
                }
            }, "agentbus-charger-boite").apply { isDaemon = true }.start()
        } else {
            try {
                chargerRejeuPerduEtBoiteSynchrone()
            } finally {
                chargementPret.complete(Unit)
            }
        }
    }

    private fun chargerRegistreInitial(): RegistreAntiRejeu {
        val fRej = fichierRejeu ?: return RegistreAntiRejeu(null)
        return if (fRej.isFile) {
            RegistreAntiRejeu(fRej)
        } else {
            RegistreAntiRejeu(fRej)
        }
    }

    private fun chargerInitialComplet() {
        try {
            val fRej = fichierRejeu
            val reg = if (fRej != null) RegistreAntiRejeu(fRej) else RegistreAntiRejeu(null)
            synchronized(verrou) {
                registreActif = reg
                registre.appliquerSnapshot(reg.exporterSnapshot())
            }
            chargerRejeuPerduEtBoiteSynchrone()
        } catch (_: OutOfMemoryError) {
            blocageRemplacementFichier = true
            avertissementChargement = "Mémoire insuffisante pour charger le magasin local."
        } catch (t: Throwable) {
            blocageRemplacementFichier = true
            avertissementChargement = "Chargement du magasin local incomplet (${t.message ?: t::class.java.simpleName})."
        }
    }

    private fun chargerRejeuPerduEtBoiteSynchrone() {
        val now = clock.instant()
        val avertissements = mutableListOf<String>()

        // 1) Vérifier l'intégrité du fichier anti-rejeu séparé (A103, A114)
        val fRej = fichierRejeu
        val fPerdu = fichierDisque?.let(::fichierRejeuPerduPour)
        val errPassagereRejeu = registreActif.erreurLecturePassagere()
        if (errPassagereRejeu != null) {
            val finFenetre = now.plusSeconds(FENETRE_DOUBLON_POSSIBLE_S)
            rejeuPerduJusqua = finFenetre
            avertissements += errPassagereRejeu
        } else if (fRej != null && fRej.exists() && (!fRej.isFile || !registreActif.estValideAuChargement())) {
            val sauvegarde = renommerFichierIllisible(fRej)
            val finFenetre = now.plusSeconds(FENETRE_DOUBLON_POSSIBLE_S)
            rejeuPerduJusqua = finFenetre
            fPerdu?.let { persisterRejeuPerdu(it, finFenetre) }
            registreActif = RegistreAntiRejeu(fRej)
            registre.effacer()
            avertissements += if (sauvegarde != null) {
                "Registre anti-rejeu abîmé, conservé sous ${sauvegarde.name} : doublons possibles pendant 12 minutes."
            } else {
                "Registre anti-rejeu illisible : doublons possibles pendant 12 minutes."
            }
        } else if (fPerdu != null && fPerdu.isFile) {
            val fin = runCatching { Instant.ofEpochSecond(fPerdu.readText(Charsets.UTF_8).trim().toLong()) }.getOrNull()
            if (fin != null && fin.isAfter(now)) {
                rejeuPerduJusqua = fin
            } else {
                runCatching { fPerdu.delete() }
            }
        }

        // 2) Charger la boîte de réception (sans traiter OOM / IOException passagère comme un fichier abîmé)
        if (fichierDisque != null && fichierDisque.isFile) {
            chargerDepuisDisque()?.let { avertissements += it }
        } else if (fichierDisque != null && fichierDisque.exists()) {
            blocageRemplacementFichier = true
            avertissements += "Boîte locale inaccessible (${fichierDisque.name} n'est pas un fichier)."
        }

        if (avertissements.isNotEmpty()) {
            avertissementChargement = avertissements.joinToString("\n")
        }
    }

    private fun persisterRejeuPerdu(fPerdu: File, fin: Instant) {
        val parent = fPerdu.parentFile
        if (parent != null && !parent.exists()) parent.mkdirs()
        val tmp = File(parent, "${fPerdu.name}.tmp")
        runCatching {
            FileOutputStream(tmp).use { out ->
                out.write(fin.epochSecond.toString().toByteArray(Charsets.UTF_8))
                out.fd.sync()
            }
            if (!tmp.renameTo(fPerdu)) {
                fPerdu.delete()
                tmp.renameTo(fPerdu)
            }
        }
    }

    fun attendreChargement() {
        chargementPret.get()
    }

    fun messages(): List<BusMessage> {
        attendreChargement()
        return synchronized(verrou) { messagesEnMemoire.toList() }
    }

    internal fun fichierOrdresIncertainsVoisin(): File? =
        fichierDisque?.parentFile?.let { File(it, "agentbus-ordres-incertains.json") }

    internal fun fichierOrdresSuivisVoisin(): File? =
        fichierDisque?.parentFile?.let { File(it, "agentbus-ordres-suivis.json") }

    internal fun fichierMessagesAttenteVoisin(): File? =
        fichierDisque?.parentFile?.let { File(it, "agentbus-messages-attente.json") }

    private fun tailleEstimeeOctets(m: BusMessage): Int =
        m.id.length + m.from.length + m.to.length + m.text.length +
            (m.thread?.length ?: 0) + (m.replyTo?.length ?: 0) +
            (m.dataJson?.length ?: 0) + (m.sentAt?.length ?: 0) +
            m.senderAccount.length + m.receivedAt.length + SURCOUT_METADONNEES_OCTETS

    fun estBloquee(): Boolean {
        attendreChargement()
        return synchronized(verrou) { blocageRemplacementFichier }
    }

    /**
     * Enregistre le message vérifié et sa clé d'anti-rejeu :
     * la boîte (bornée en nombre et en octets, `donnees` en texte) est d'abord écrite avec `fd.sync()`,
     * puis l'anti-rejeu est persisté avec `fd.sync()` dans son propre fichier.
     * Si l'écriture de la boîte échoue, aucune clé n'est retenue en mémoire ni sur disque.
     */
    fun enregistrerMessageEtRejeu(
        msg: BusMessage,
        expire: Instant,
        maintenant: Instant,
    ): BusMessage {
        attendreChargement()
        val org = msg.organisation
            ?: throw ErreurFederationProtocole("champ_invalide", "organisation absente du message")
        val zoneOrig = msg.zoneOrigine
            ?: throw ErreurFederationProtocole("champ_invalide", "zone_origine absente du message")
        synchronized(verrou) {
            if (blocageRemplacementFichier) {
                // A117 : retenter une lecture du fichier sur disque avant de rester bloqué sans fin.
                blocageRemplacementFichier = false
                avertissementChargement = null
                chargerRejeuPerduEtBoiteSynchrone()
            }
            if (blocageRemplacementFichier) {
                throw ErreurFederationProtocole(
                    "stockage_indisponible",
                    avertissementChargement ?: "fichier boîte illisible conservé sans remplacement",
                )
            }
            if (fichierDisque?.isDirectory == true) {
                throw ErreurFederationProtocole(
                    "stockage_indisponible",
                    "cible boîte est un répertoire : ${fichierDisque.absolutePath}",
                )
            }
            val estDoublon = rejeuPerduJusqua?.let { maintenant.isBefore(it) } == true
            if (!estDoublon) {
                val fPerdu = fichierDisque?.let(::fichierRejeuPerduPour)
                if (fPerdu != null && fPerdu.exists()) runCatching { fPerdu.delete() }
                rejeuPerduJusqua = null
            }

            val snapshotRejeu = registre.preparerNouvelEtat(org, zoneOrig, msg.id, expire, maintenant)
            val existantDansBoite = messagesEnMemoire.firstOrNull {
                it.organisation == org && it.zoneOrigine == zoneOrig && it.id == msg.id
            }
            val msgAllégé = existantDansBoite
                ?: msg.allegePourStockage(avecDoublonPossible = msg.doublonPossible || estDoublon)

            // 1) Écrire d'abord la boîte (en streaming, données en texte), sans dupliquer un message déjà présent.
            if (existantDansBoite == null) {
                val snapshotInbox = ArrayDeque(messagesEnMemoire)
                snapshotInbox.addFirst(msgAllégé)
                var totalOctets = snapshotInbox.sumOf(::tailleEstimeeOctets)
                while (snapshotInbox.size > maxMessages || (snapshotInbox.size > 1 && totalOctets > maxTotalOctets)) {
                    val retire = snapshotInbox.removeLast()
                    totalOctets -= tailleEstimeeOctets(retire)
                }
                persisterBoiteAtomique(snapshotInbox.toList())
                messagesEnMemoire.clear()
                messagesEnMemoire.addAll(snapshotInbox)
            }

            // 2) Écrire ensuite le registre anti-rejeu dans son propre fichier (avec fd.sync).
            registreActif.persisterSnapshot(snapshotRejeu)
            registre.appliquerSnapshot(snapshotRejeu)
            return msgAllégé
        }
    }

    fun effacer() {
        attendreChargement()
        synchronized(verrou) {
            registre.effacer()
            registreActif.effacer()
            messagesEnMemoire.clear()
            avertissementChargement = null
            blocageRemplacementFichier = false
            rejeuPerduJusqua = null
            fichierDisque?.let(::effacerFichiers)
        }
    }

    private fun renommerFichierIllisible(f: File): File? {
        val parent = f.parentFile
        val base = "${f.name}.illisible-${System.currentTimeMillis()}"
        var cible = File(parent, base)
        var suffixe = 1
        while (cible.exists()) {
            cible = File(parent, "$base-${suffixe++}")
        }
        return if (f.renameTo(cible)) cible else null
    }

    private fun chargerDepuisDisque(): String? {
        val f = fichierDisque ?: return null
        if (!f.isFile) return null
        return try {
            val limiteOctets = maxOf(maxTotalOctets.toLong() * 3L, 8L * 1024L * 1024L)
            if (f.length() > limiteOctets) {
                throw IllegalArgumentException("fichier boîte dépasse la taille autorisée (${f.length()} octets)")
            }
            val brut = f.readText(Charsets.UTF_8)
            val obj = CanonicalJson.parseStrictObject(
                text = brut,
                maxBytes = limiteOctets.toInt(),
                maxDepth = MAX_PROFONDEUR_FICHIER,
            )
            val version = (obj["v"] as? Number)?.toLong()
            if (version != 1L) {
                throw IllegalArgumentException("version de boîte non gérée : $version")
            }
            // Migration douce si un ancien fichier contenait 'rejeu' et aucun fichier .rejeu n'existe encore
            val rejeuRaw = obj["rejeu"] as? List<*>
            if (rejeuRaw != null && fichierRejeu?.exists() != true) {
                val rejeuMap = linkedMapOf<String, Long>()
                for (item in rejeuRaw) {
                    val entry = item as? Map<*, *> ?: throw IllegalArgumentException("entrée 'rejeu' invalide")
                    val cle = entry["cle"] as? String ?: throw IllegalArgumentException("clé 'rejeu' absente")
                    val fin = (entry["fin"] as? Number)?.toLong() ?: throw IllegalArgumentException("fin 'rejeu' absente")
                    rejeuMap[cle] = fin
                }
                if (rejeuMap.isNotEmpty()) {
                    registre.appliquerSnapshot(rejeuMap)
                    runCatching { registreActif.persisterSnapshot(rejeuMap) }
                }
            }
            val inboxRaw = obj["inbox"] as? List<*>
                ?: throw IllegalArgumentException("champ 'inbox' invalide")
            val loadedInbox = mutableListOf<BusMessage>()
            for (item in inboxRaw) {
                val m = item as? Map<*, *> ?: throw IllegalArgumentException("entrée 'inbox' invalide")
                loadedInbox += decoderMessage(m)
                    ?: throw IllegalArgumentException("message 'inbox' illisible")
            }
            synchronized(verrou) {
                messagesEnMemoire.clear()
                var total = 0
                val clesVues = mutableSetOf<String>()
                for (msg in loadedInbox) {
                    if (messagesEnMemoire.size >= maxMessages) break
                    val org = msg.organisation
                    val zoneOrig = msg.zoneOrigine
                    if (org != null && zoneOrig != null && !clesVues.add(RegistreAntiRejeu.cleRejeu(org, zoneOrig, msg.id))) {
                        continue
                    }
                    val t = tailleEstimeeOctets(msg)
                    if (messagesEnMemoire.isNotEmpty() && total + t > maxTotalOctets) break
                    messagesEnMemoire.addLast(msg)
                    total += t
                }
                // Reprendre dans l'anti-rejeu la clé et l'expiration de chaque message chargé depuis la boîte.
                val nowEpoch = clock.instant().epochSecond
                val fusion = registreActif.exporterSnapshot()
                var rejeuModifie = false
                for (m in loadedInbox) {
                    val org = m.organisation ?: continue
                    val zoneOrig = m.zoneOrigine ?: continue
                    val exp = m.expireEpochSec ?: continue
                    val fin = exp + LectureStricteProtocole.TOLERANCE_HORLOGE_S
                    if (fin >= nowEpoch) {
                        val cle = RegistreAntiRejeu.cleRejeu(org, zoneOrig, m.id)
                        val existant = fusion[cle]
                        if (existant == null || fin > existant) {
                            fusion[cle] = fin
                            rejeuModifie = true
                        }
                    }
                }
                if (rejeuModifie) {
                    registreActif.appliquerSnapshot(fusion)
                    registre.appliquerSnapshot(fusion)
                }
            }
            null
        } catch (oom: OutOfMemoryError) {
            // A102 : ne jamais renommer/perdre un fichier sain sur manque de mémoire.
            blocageRemplacementFichier = true
            "Mémoire insuffisante pour relire la boîte locale : le fichier sain est conservé."
        } catch (io: IOException) {
            // A102 : une erreur de lecture passagère ne doit pas déclarer le fichier abîmé.
            blocageRemplacementFichier = true
            "Boîte locale temporairement inaccessible (${io.message ?: io::class.java.simpleName}) : conservée intacte."
        } catch (e: Exception) {
            val sauvegarde = renommerFichierIllisible(f)
            if (sauvegarde != null) {
                "Boîte locale illisible (${e.message ?: e::class.java.simpleName}), conservée sous ${sauvegarde.name}."
            } else {
                blocageRemplacementFichier = true
                "Boîte locale illisible (${e.message ?: e::class.java.simpleName}) et conservée sans remplacement."
            }
        }
    }

    private fun persisterBoiteAtomique(inbox: List<BusMessage>) {
        val f = fichierDisque ?: return
        try {
            if (f.isDirectory) {
                throw IOException("cible est un répertoire : ${f.absolutePath}")
            }
            val parent = f.parentFile
            if (parent != null && !parent.exists() && !parent.mkdirs()) {
                throw IOException("impossible de créer ${parent.absolutePath}")
            }
            val tmp = File(parent, "${f.name}.tmp")
            if (tmp.isDirectory) {
                throw IOException("temporaire invalide : ${tmp.absolutePath}")
            }
            FileOutputStream(tmp).use { fos ->
                val writer = BufferedWriter(OutputStreamWriter(fos, Charsets.UTF_8))
                writer.write("{\"inbox\":[")
                inbox.forEachIndexed { idx, msg ->
                    if (idx > 0) writer.write(",")
                    writer.write(CanonicalJson.compact(encoderMessage(msg)))
                }
                writer.write("],\"v\":1}")
                writer.flush()
                fos.fd.sync()
            }
            if (!tmp.renameTo(f)) {
                if (f.exists() && (!f.isFile || !f.delete())) {
                    throw IOException("impossible de remplacer ${f.name}")
                }
                if (!tmp.renameTo(f)) {
                    throw IOException("impossible de renommer vers ${f.name}")
                }
            }
        } catch (e: Exception) {
            throw ErreurFederationProtocole(
                "stockage_indisponible",
                "impossible d'enregistrer la boîte sur disque : ${e.message ?: e::class.java.simpleName}",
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
        "data_json" to m.dataJson,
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
        "doublon_possible" to m.doublonPossible,
    )

    private fun decoderMessage(m: Map<*, *>): BusMessage? {
        val id = m["id"] as? String ?: return null
        val from = m["from"] as? String ?: return null
        val to = m["to"] as? String ?: return null
        val text = m["text"] as? String ?: return null
        val receivedAt = m["received_at"] as? String ?: return null
        val dataJson = (m["data_json"] as? String)
            ?: m["data"]?.let { CanonicalJson.compact(it) }
        return BusMessage(
            id = id,
            from = from,
            to = to,
            text = text,
            thread = m["thread"] as? String,
            replyTo = m["reply_to"] as? String,
            data = null,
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
            dataJson = dataJson,
            doublonPossible = m["doublon_possible"] == true,
        )
    }
}
