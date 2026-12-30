package ca.technomagniaque.agentbus.federation

import java.security.MessageDigest
import java.time.Instant

/** Texte signé par un administrateur (`preuves.py`). */
data class AccordSigne(
    val empreinte: String,
    val cle: String?,
)

data class AdministrateurZone(
    val genre: String,
    val cle: String,
    val groupe: String? = null,
)

data class DocumentReglages(
    val organisation: String,
    val zone: String,
    val version: Long,
    val emis: Instant,
    val levee: Boolean,
    val ouverture: String,
    val nomination: String,
    val seuil: Int,
    val successeur: String,
    val vol: Int,
    val secoursPartage: String,
    val genres: Set<String>,
    val administrateurs: Map<String, AdministrateurZone>,
    val decisions: Set<String>,
    val empreinte: String,
    val garde: Boolean = false,
)

data class PreuveIdentifiant(
    val machine: String,
    val brule: Long,
    val valable: Long,
    val empreinte: String,
    val cle: String?,
)

data class DocumentIdentifiants(
    val organisation: String,
    val zone: String,
    val groupe: String?,
    val mandat: Long,
    val version: Long,
    val emis: Instant,
    val brules: Map<String, Long>,
    val preuves: List<PreuveIdentifiant>,
    val suspendus: Set<String>,
    val empreinte: String,
    val signataire: String = "",
    val garde: Boolean = false,
)

data class DocumentClesOrdres(
    val organisation: String,
    val zone: String,
    val groupe: String?,
    val mandat: Long,
    val version: Long,
    val emis: Instant,
    val cles: Map<String, String>,
    val accords: Map<String, List<AccordSigne>>,
    val empreinte: String,
    val signataire: String = "",
    val garde: Boolean = false,
    val cleSignataire: String = "",
)

enum class StatutCleOrdres {
    ACCORDEE,
    EN_ATTENTE_ACCORD_ADMINISTRATEUR,
}

/**
 * Vérification stricte des documents de gouvernance de clés d'ordres (§ 3) :
 * - `preuves.py` (`lireSignee`) ;
 * - `cles_ordres.py` (`verifierClesOrdres`, 41 vecteurs) ;
 * - `reglages.py` et `identifiants.py` pour juger quels accords d'administrateur comptent (`cles_accordees`, 12 vecteurs).
 */
object ClesOrdres {
    private const val MAX_CLES_ORDRES = 1024 * 1024
    private const val MAX_REGLAGES = 1024 * 1024
    private const val MAX_IDENTIFIANTS = 1024 * 1024
    private const val MAX_TEXTE = 4096
    private const val MAX_TELEPHONES = 1000
    private const val MAX_ACCORDS = 4
    private const val MAX_CLE = 256

    private val PREFIXE_CLES_ORDRES = "agentbus-cles-ordres-v1\n".toByteArray(Charsets.UTF_8)
    private val PREFIXE_ACCORD_CLE = "agentbus-cle-ordres-accord-v1\n".toByteArray(Charsets.UTF_8)
    private val PREFIXE_REGLAGES = "agentbus-reglages-v1\n".toByteArray(Charsets.UTF_8)
    private val PREFIXE_ACCORD_REGLAGES = "agentbus-reglages-accord-v1\n".toByteArray(Charsets.UTF_8)
    private val PREFIXE_IDENTIFIANTS = "agentbus-identifiants-v1\n".toByteArray(Charsets.UTF_8)
    private val PREFIXE_AUTORISATION = "agentbus-autorisation-v1\n".toByteArray(Charsets.UTF_8)

    private val CLES_SIG_ADMIN = setOf("texte", "cle", "sig")
    private val CLES_ENVELOPPE_SIMPLE = setOf("corps", "cert_pem", "sig")
    private val CLES_CORPS_CLES_ORDRES = setOf("v", "organisation", "zone", "groupe", "mandat", "version", "emis", "cles")
    private val CLES_ENTREE_CLE = setOf("cle", "depuis", "accords")
    private val CLES_ACCORD_CLE_TEXTE = setOf("v", "organisation", "zone", "groupe", "machine", "cle", "emis")

    private val GENRES = setOf("telephone", "cle_materielle", "phrase")
    private val OUVERTURES = setOf("sensible", "toujours", "jamais")
    private val NOMINATIONS = setOf("secours", "principal_et_administrateur")
    private val SUCCESSEURS = setOf("principal_et_administrateur", "principal")
    private val SECOURS_PARTAGE = setOf("deux_juges", "un_administrateur")

    private fun sha256Hex(texte: String): String =
        MessageDigest.getInstance("SHA-256").digest(texte.toByteArray(Charsets.UTF_8))
            .joinToString("") { "%02x".format(it) }

    private fun lireGroupeFacultatif(valeur: Any?, nom: String): String? {
        if (valeur == null) return null
        val m = LectureStricteProtocole.machineOrigine(valeur, nom)
        if (m == LectureStricteProtocole.PRINCIPAL) {
            LectureStricteProtocole.refus("$nom : null désigne toute la zone", "champ_invalide")
        }
        return m
    }

    fun lireSignee(valeur: Any?, nom: String, maximum: Int, octets: (String) -> ByteArray): Pair<String, String?> {
        val c = LectureStricteProtocole.exigerChampsExacts(valeur, CLES_SIG_ADMIN, nom)
        val texte = LectureStricteProtocole.chaine(c["texte"], maximum, "$nom.texte")
        val cleVal = c["cle"]
        val sigVal = c["sig"]
        if (cleVal == null && sigVal == null) return texte to null
        if (cleVal == null || sigVal == null) {
            LectureStricteProtocole.refus("$nom : clé et signature vont ensemble", "champ_invalide")
        }
        val cleDer = LectureStricteProtocole.base64Strict(cleVal, MAX_CLE, "$nom.cle")
        val sig = LectureStricteProtocole.base64Strict(sigVal, LectureStricteProtocole.MAX_SIGNATURE, "$nom.sig")
        val cle = ConfianceLocale.chargerClePubliqueP256Der(cleDer)
        ConfianceLocale.verifierSignatureEcdsa(cle, sig, octets(texte))
        return texte to ConfianceLocale.empreinteCleSpki(cle)
    }

    fun verifierClesOrdres(brut: String, confiance: ConfianceLocale, maintenant: Instant): DocumentClesOrdres {
        val env = LectureStricteProtocole.exigerChampsExacts(
            LectureStricteProtocole.lireObjetJsonStrict(brut, MAX_CLES_ORDRES),
            CLES_ENVELOPPE_SIMPLE,
            "document de clés d'ordres",
        )
        val corps = LectureStricteProtocole.chaine(env["corps"], MAX_CLES_ORDRES, "document de clés d'ordres.corps")
        val certPem = LectureStricteProtocole.chaine(env["cert_pem"], LectureStricteProtocole.MAX_CERT_PEM, "document de clés d'ordres.cert_pem")
        val sig = LectureStricteProtocole.base64Strict(env["sig"], LectureStricteProtocole.MAX_SIGNATURE, "document de clés d'ordres.sig")

        val obj = LectureStricteProtocole.exigerChampsExacts(
            LectureStricteProtocole.lireObjetJsonStrict(corps, MAX_CLES_ORDRES),
            CLES_CORPS_CLES_ORDRES,
            "clés d'ordres",
        )
        LectureStricteProtocole.version1(obj["v"], "cles_ordres.v")
        val organisation = LectureStricteProtocole.identifiant(obj["organisation"], "cles_ordres.organisation")
        val zone = LectureStricteProtocole.identifiant(obj["zone"], "cles_ordres.zone")
        val groupe = lireGroupeFacultatif(obj["groupe"], "cles_ordres.groupe")
        val mandat = LectureStricteProtocole.entierPositif(obj["mandat"], "cles_ordres.mandat")
        val version = LectureStricteProtocole.entierPositif(obj["version"], "cles_ordres.version")
        val emis = LectureStricteProtocole.dateUtcStrict(obj["emis"], "cles_ordres.emis")

        @Suppress("UNCHECKED_CAST")
        val clesRaw = obj["cles"] as? Map<String, Any?>
            ?: LectureStricteProtocole.refus("cles_ordres.cles : table de $MAX_TELEPHONES téléphones au plus attendue")
        if (clesRaw.size > MAX_TELEPHONES) {
            LectureStricteProtocole.refus("cles_ordres.cles : table de $MAX_TELEPHONES téléphones au plus attendue")
        }

        val cles = linkedMapOf<String, String>()
        val accords = linkedMapOf<String, List<AccordSigne>>()
        val maxEmisAccorde = emis.plusSeconds(LectureStricteProtocole.TOLERANCE_HORLOGE_S)

        for ((machineRaw, entreeRaw) in clesRaw) {
            val machine = LectureStricteProtocole.machine(machineRaw, "cles_ordres.cles")
            val entree = LectureStricteProtocole.exigerChampsExacts(entreeRaw, CLES_ENTREE_CLE, "cles_ordres.cles[$machine]")
            val cleHex = LectureStricteProtocole.empreinteSha256(entree["cle"], "cles_ordres.cles[$machine].cle")
            val depuis = LectureStricteProtocole.dateUtcStrict(entree["depuis"], "cles_ordres.cles[$machine].depuis")
            if (depuis.isAfter(maxEmisAccorde)) {
                LectureStricteProtocole.refus("clé datée après le document qui la contient", "dates_incoherentes")
            }
            val accordsRaw = entree["accords"] as? List<*>
                ?: LectureStricteProtocole.refus("cles_ordres.cles[$machine].accords : liste attendue")
            if (accordsRaw.size > MAX_ACCORDS) {
                LectureStricteProtocole.refus("cles_ordres.cles[$machine].accords : $MAX_ACCORDS accords au plus")
            }
            val listeAccords = accordsRaw.mapIndexed { idx, accItem ->
                val (texte, cleSign) = lireSignee(accItem, "cles_ordres.cles[$machine].accords[$idx]", MAX_TEXTE) {
                    PREFIXE_ACCORD_CLE + it.toByteArray(Charsets.UTF_8)
                }
                val lu = LectureStricteProtocole.exigerChampsExacts(
                    LectureStricteProtocole.lireObjetJsonStrict(texte, MAX_TEXTE),
                    CLES_ACCORD_CLE_TEXTE,
                    "accord",
                )
                LectureStricteProtocole.version1(lu["v"], "accord.v")
                val accOrg = LectureStricteProtocole.identifiant(lu["organisation"], "accord.organisation")
                val accZone = LectureStricteProtocole.identifiant(lu["zone"], "accord.zone")
                val accGrp = lireGroupeFacultatif(lu["groupe"], "accord.groupe")
                val accMach = LectureStricteProtocole.machine(lu["machine"], "accord.machine")
                val accCle = LectureStricteProtocole.empreinteSha256(lu["cle"], "accord.cle")
                val accEmis = LectureStricteProtocole.dateUtcStrict(lu["emis"], "accord.emis")
                if (accOrg != organisation || accZone != zone || accGrp != groupe || accMach != machine || accCle != cleHex) {
                    LectureStricteProtocole.refus("$machine : accord donné pour une autre clé ou un autre document", "champ_invalide")
                }
                if (accEmis.isAfter(maxEmisAccorde)) {
                    LectureStricteProtocole.refus("$machine : accord daté après le document qui le contient", "dates_incoherentes")
                }
                AccordSigne(empreinte = sha256Hex(texte), cle = cleSign)
            }
            cles[machine] = cleHex
            accords[machine] = listeAccords
        }

        if (cles.values.distinct().size != cles.size) {
            LectureStricteProtocole.refus("cles_ordres.cles : une clé n'appartient qu'à un téléphone", "champ_invalide")
        }

        val doc = DocumentClesOrdres(
            organisation = organisation,
            zone = zone,
            groupe = groupe,
            mandat = mandat,
            version = version,
            emis = emis,
            cles = cles,
            accords = accords,
            empreinte = sha256Hex(corps),
        )
        confiance.exigerGestion(doc.organisation, doc.zone)
        val cert = confiance.verifierCertificat(certPem, doc.organisation, maintenant, document = doc.empreinte)
        if (!confiance.signePourGroupe(cert, doc.zone, doc.groupe, doc.mandat)) {
            LectureStricteProtocole.refus("ce signataire ne retient pas les clés de ces téléphones", "cles_ordres_non_signees")
        }
        ConfianceLocale.verifierSignatureEcdsa(cert.clePublique, sig, PREFIXE_CLES_ORDRES + corps.toByteArray(Charsets.UTF_8))
        LectureStricteProtocole.controlerDates(doc.emis, maintenant, doc.version, doc.mandat)
        return doc.copy(
            signataire = cert.cn,
            garde = cert.garde,
            cleSignataire = ConfianceLocale.empreinteCleSpki(cert.clePublique),
        )
    }

    fun verifierReglages(brut: String, confiance: ConfianceLocale, maintenant: Instant): DocumentReglages {
        val env = LectureStricteProtocole.exigerChampsExacts(
            LectureStricteProtocole.lireObjetJsonStrict(brut, MAX_REGLAGES),
            setOf("corps", "signatures", "accords"),
            "document de réglages",
        )
        val corps = LectureStricteProtocole.chaine(env["corps"], MAX_REGLAGES, "réglages.corps")
        val obj = LectureStricteProtocole.exigerChampsExacts(
            LectureStricteProtocole.lireObjetJsonStrict(corps, MAX_REGLAGES),
            setOf(
                "v", "organisation", "zone", "version", "emis", "levee", "ouverture", "nomination",
                "seuil", "successeur", "vol", "secours_partage", "genres", "administrateurs", "decisions",
            ),
            "réglages",
        )
        LectureStricteProtocole.version1(obj["v"], "réglages.v")
        val organisation = LectureStricteProtocole.identifiant(obj["organisation"], "réglages.organisation")
        val zone = LectureStricteProtocole.identifiant(obj["zone"], "réglages.zone")
        val version = LectureStricteProtocole.entierPositif(obj["version"], "réglages.version")
        val emis = LectureStricteProtocole.dateUtcStrict(obj["emis"], "réglages.emis")
        val levee = obj["levee"] as? Boolean ?: LectureStricteProtocole.refus("réglages.levee : booléen attendu")
        val ouverture = (obj["ouverture"] as? String)?.takeIf { it in OUVERTURES }
            ?: LectureStricteProtocole.refus("réglages.ouverture : invalide")
        val nomination = (obj["nomination"] as? String)?.takeIf { it in NOMINATIONS }
            ?: LectureStricteProtocole.refus("réglages.nomination : invalide")
        val seuil = LectureStricteProtocole.entierPositif(obj["seuil"], "réglages.seuil").toInt()
        if (seuil !in setOf(1, 2)) LectureStricteProtocole.refus("réglages.seuil : 1 ou 2 attendu")
        val successeur = (obj["successeur"] as? String)?.takeIf { it in SUCCESSEURS }
            ?: LectureStricteProtocole.refus("réglages.successeur : invalide")
        val vol = LectureStricteProtocole.entierPositif(obj["vol"], "réglages.vol").toInt()
        if (vol !in setOf(1, 2, 3)) LectureStricteProtocole.refus("réglages.vol : 1, 2 ou 3 attendu")
        val secoursPartage = (obj["secours_partage"] as? String)?.takeIf { it in SECOURS_PARTAGE }
            ?: LectureStricteProtocole.refus("réglages.secours_partage : invalide")
        val genresRaw = obj["genres"] as? List<*> ?: LectureStricteProtocole.refus("réglages.genres : liste attendue")
        if (genresRaw.isEmpty() || genresRaw.size > GENRES.size) LectureStricteProtocole.refus("réglages.genres : invalide")
        val genres = genresRaw.mapTo(linkedSetOf()) { item ->
            (item as? String)?.takeIf { it in GENRES } ?: LectureStricteProtocole.refus("réglages.genres : genre inconnu")
        }
        @Suppress("UNCHECKED_CAST")
        val adminsRaw = obj["administrateurs"] as? Map<String, Any?>
            ?: LectureStricteProtocole.refus("réglages.administrateurs : objet attendu")
        if (adminsRaw.size > 100) LectureStricteProtocole.refus("réglages.administrateurs : 100 au plus")
        val admins = linkedMapOf<String, AdministrateurZone>()
        for ((mRaw, aRaw) in adminsRaw) {
            val nom = LectureStricteProtocole.machine(mRaw, "réglages.administrateurs")
            val ac = LectureStricteProtocole.exigerChampsExacts(aRaw, setOf("genre", "cle", "groupe"), "administrateur")
            val g = (ac["genre"] as? String)?.takeIf { it in GENRES }
                ?: LectureStricteProtocole.refus("administrateur.genre : invalide")
            val cle = LectureStricteProtocole.empreinteSha256(ac["cle"], "administrateur.cle")
            val grp = lireGroupeFacultatif(ac["groupe"], "administrateur.groupe")
            admins[nom] = AdministrateurZone(g, cle, grp)
        }
        if (admins.values.map { it.cle }.distinct().size != admins.size) {
            LectureStricteProtocole.refus("réglages.administrateurs : une clé n'appartient qu'à un administrateur")
        }
        val decRaw = obj["decisions"] as? List<*> ?: LectureStricteProtocole.refus("réglages.decisions : liste attendue")
        if (decRaw.size > 10_000) LectureStricteProtocole.refus("réglages.decisions : trop longue")
        val decisions = decRaw.mapIndexedTo(linkedSetOf()) { i, item ->
            LectureStricteProtocole.empreinteSha256(item, "réglages.decisions[$i]")
        }
        val empreinte = sha256Hex(corps)
        confiance.exigerGestion(organisation, zone)

        val sigsRaw = env["signatures"] as? List<*> ?: LectureStricteProtocole.refus("réglages.signatures : liste attendue")
        if (sigsRaw.isEmpty() || sigsRaw.size > 16) LectureStricteProtocole.refus("réglages.signatures : invalide")
        val certs = mutableListOf<CertificatMembreVerifie>()
        for (sItem in sigsRaw) {
            val s = LectureStricteProtocole.exigerChampsExacts(sItem, setOf("role", "organisation", "cert_pem", "sig"), "signature réglages")
            if (s["role"] != "autorite" || s["organisation"] != organisation) {
                LectureStricteProtocole.refus("seule l'organisation concernée signe ses réglages", "reglages_non_signes")
            }
            val certPem = LectureStricteProtocole.chaine(s["cert_pem"], LectureStricteProtocole.MAX_CERT_PEM, "cert_pem")
            val sigBytes = LectureStricteProtocole.base64Strict(s["sig"], LectureStricteProtocole.MAX_SIGNATURE, "sig")
            val cert = confiance.verifierCertificat(certPem, organisation, maintenant, document = empreinte)
            certs += cert
            ConfianceLocale.verifierSignatureEcdsa(cert.clePublique, sigBytes, PREFIXE_REGLAGES + corps.toByteArray(Charsets.UTF_8))
        }
        if (!confiance.regleLaZone(certs)) {
            LectureStricteProtocole.refus("les réglages d'une zone se signent avec le secours", "reglages_non_signes")
        }
        val accordsRaw = env["accords"] as? List<*> ?: LectureStricteProtocole.refus("réglages.accords : liste attendue")
        if (accordsRaw.size > 4) LectureStricteProtocole.refus("réglages.accords : 4 au plus")
        val clesAccords = mutableSetOf<String>()
        for (aItem in accordsRaw) {
            val a = LectureStricteProtocole.exigerChampsExacts(aItem, setOf("cle", "sig"), "accord réglages")
            val (_, cleA) = lireSignee(mapOf("texte" to corps, "cle" to a["cle"], "sig" to a["sig"]), "accord réglages", MAX_REGLAGES) {
                PREFIXE_ACCORD_REGLAGES + it.toByteArray(Charsets.UTF_8)
            }
            if (cleA != null && !clesAccords.add(cleA)) {
                LectureStricteProtocole.refus("un administrateur ne donne son accord qu'une fois", "champ_invalide")
            }
        }
        LectureStricteProtocole.controlerDates(emis, maintenant, version)
        val machinesCtrl = confiance.zone(zone).controleurs.values.map { it.machine }.toSet()
        if (admins.keys.any { IdentifiantsZone.separerNumero(it).first in machinesCtrl }) {
            LectureStricteProtocole.refus("la machine d'un contrôleur n'est pas un administrateur", "champ_invalide")
        }
        return DocumentReglages(
            organisation = organisation,
            zone = zone,
            version = version,
            emis = emis,
            levee = levee,
            ouverture = ouverture,
            nomination = nomination,
            seuil = seuil,
            successeur = successeur,
            vol = vol,
            secoursPartage = secoursPartage,
            genres = genres,
            administrateurs = admins,
            decisions = decisions,
            empreinte = empreinte,
            garde = certs.any { it.garde },
        )
    }

    fun verifierIdentifiants(brut: String, confiance: ConfianceLocale, maintenant: Instant): DocumentIdentifiants {
        val env = LectureStricteProtocole.exigerChampsExacts(
            LectureStricteProtocole.lireObjetJsonStrict(brut, MAX_IDENTIFIANTS),
            CLES_ENVELOPPE_SIMPLE,
            "document d'identifiants",
        )
        val corps = LectureStricteProtocole.chaine(env["corps"], MAX_IDENTIFIANTS, "identifiants.corps")
        val certPem = LectureStricteProtocole.chaine(env["cert_pem"], LectureStricteProtocole.MAX_CERT_PEM, "identifiants.cert_pem")
        val sig = LectureStricteProtocole.base64Strict(env["sig"], LectureStricteProtocole.MAX_SIGNATURE, "identifiants.sig")
        val obj = LectureStricteProtocole.exigerChampsExacts(
            LectureStricteProtocole.lireObjetJsonStrict(corps, MAX_IDENTIFIANTS),
            setOf("v", "organisation", "zone", "groupe", "mandat", "version", "emis", "brules", "preuves", "suspendus"),
            "identifiants",
        )
        LectureStricteProtocole.version1(obj["v"], "identifiants.v")
        val organisation = LectureStricteProtocole.identifiant(obj["organisation"], "identifiants.organisation")
        val zone = LectureStricteProtocole.identifiant(obj["zone"], "identifiants.zone")
        val groupe = lireGroupeFacultatif(obj["groupe"], "identifiants.groupe")
        val mandat = LectureStricteProtocole.entierPositif(obj["mandat"], "identifiants.mandat")
        val version = LectureStricteProtocole.entierPositif(obj["version"], "identifiants.version")
        val emis = LectureStricteProtocole.dateUtcStrict(obj["emis"], "identifiants.emis")

        @Suppress("UNCHECKED_CAST")
        val brulesRaw = obj["brules"] as? Map<String, Any?>
            ?: LectureStricteProtocole.refus("identifiants.brules : objet attendu")
        val brules = linkedMapOf<String, Long>()
        for ((mRaw, nRaw) in brulesRaw) {
            val m = LectureStricteProtocole.machineOrigine(mRaw, "identifiants.brules")
            val n = LectureStricteProtocole.entierPositif(nRaw, "identifiants.brules[$m]")
            if (n > 9999) LectureStricteProtocole.refus("identifiants.brules[$m] : numéro <= 9999 attendu")
            brules[m] = n
        }
        val preuvesRaw = obj["preuves"] as? List<*> ?: LectureStricteProtocole.refus("identifiants.preuves : liste attendue")
        val preuves = preuvesRaw.mapIndexed { i, pItem ->
            val (texte, cle) = lireSignee(pItem, "identifiants.preuves[$i]", MAX_TEXTE) {
                PREFIXE_AUTORISATION + it.toByteArray(Charsets.UTF_8)
            }
            val pObj = LectureStricteProtocole.exigerChampsExacts(
                LectureStricteProtocole.lireObjetJsonStrict(texte, MAX_TEXTE),
                setOf("v", "organisation", "zone", "machine", "brule", "valable"),
                "autorisation",
            )
            LectureStricteProtocole.version1(pObj["v"], "autorisation.v")
            val po = LectureStricteProtocole.identifiant(pObj["organisation"], "autorisation.organisation")
            val pz = LectureStricteProtocole.identifiant(pObj["zone"], "autorisation.zone")
            if (po != organisation || pz != zone) {
                LectureStricteProtocole.refus("preuve donnée pour une autre zone ou une autre organisation", "champ_invalide")
            }
            val pm = LectureStricteProtocole.machineOrigine(pObj["machine"], "autorisation.machine")
            val pb = LectureStricteProtocole.entierPositif(pObj["brule"], "autorisation.brule")
            val pv = LectureStricteProtocole.entierPositif(pObj["valable"], "autorisation.valable")
            PreuveIdentifiant(pm, pb, pv, sha256Hex(texte), cle)
        }
        val suspRaw = obj["suspendus"] as? List<*> ?: LectureStricteProtocole.refus("identifiants.suspendus : liste attendue")
        val suspendus = suspRaw.mapIndexed { i, s -> LectureStricteProtocole.machineOrigine(s, "identifiants.suspendus[$i]") }
        if (suspendus.distinct().size != suspendus.size) {
            LectureStricteProtocole.refus("identifiants.suspendus : doublon", "champ_invalide")
        }
        val empreinte = sha256Hex(corps)
        confiance.exigerGestion(organisation, zone)
        val cert = confiance.verifierCertificat(certPem, organisation, maintenant, document = empreinte)
        if (!confiance.signePourGroupe(cert, zone, groupe, mandat, blocages = (groupe == null))) {
            LectureStricteProtocole.refus("ce signataire ne décide pas pour ces machines", "identifiants_non_signes")
        }
        ConfianceLocale.verifierSignatureEcdsa(cert.clePublique, sig, PREFIXE_IDENTIFIANTS + corps.toByteArray(Charsets.UTF_8))
        LectureStricteProtocole.controlerDates(emis, maintenant, version, mandat)
        return DocumentIdentifiants(
            organisation = organisation,
            zone = zone,
            groupe = groupe,
            mandat = mandat,
            version = version,
            emis = emis,
            brules = brules,
            preuves = preuves,
            suspendus = suspendus.toSet(),
            empreinte = empreinte,
            signataire = cert.cn,
            garde = cert.garde,
        )
    }
}

/**
 * État en vigueur des identifiants et des clés d'ordres accordées (`numeros.py`).
 * Une clé sans accord d'administrateur n'est jamais retenue et donne [StatutCleOrdres.EN_ATTENTE_ACCORD_ADMINISTRATEUR].
 */
class RegistreIdentifiants(
    documentsIdentifiants: List<DocumentIdentifiants> = emptyList(),
    reglagesList: List<DocumentReglages> = emptyList(),
    clesOrdresList: List<DocumentClesOrdres> = emptyList(),
    telephonesAttribues: Set<Triple<String, String, String>> = emptySet(),
    accordsMorts: Set<String> = emptySet(),
) {
    private data class Place(val organisation: String, val zone: String, val groupe: String?, val machine: String)

    private val reglages: Map<Pair<String, String>, DocumentReglages> =
        reglagesList.associateBy { it.organisation to it.zone }
    private val brules = linkedMapOf<Place, Long>()
    private val suspendus = linkedSetOf<Place>()
    private val clesEnRegleParLieu = linkedMapOf<Pair<String, String>, Map<String, String?>>()
    private val clesOrdresAccordees = linkedMapOf<Place, Pair<String, String>>()
    private val clesEnAttente = linkedSetOf<Place>()

    init {
        for (d in documentsIdentifiants) {
            for ((m, n) in d.brules) {
                val p = Place(d.organisation, d.zone, d.groupe, m)
                brules[p] = maxOf(n, brules[p] ?: 0L)
            }
            for (m in d.suspendus) {
                suspendus += Place(d.organisation, d.zone, d.groupe, m)
            }
        }
        for ((lieu, r) in reglages) {
            val valides = linkedMapOf<String, String?>()
            for ((nom, admin) in r.administrateurs) {
                val (origine, numero) = IdentifiantsZone.separerNumero(nom)
                val groupeQualifie = "${r.organisation}/${admin.groupe ?: LectureStricteProtocole.PRINCIPAL}"
                if (admin.genre in r.genres &&
                    numero > brule(r.zone, groupeQualifie, origine) &&
                    !suspendu(r.zone, groupeQualifie, origine)
                ) {
                    valides[admin.cle] = admin.groupe
                }
            }
            clesEnRegleParLieu[lieu] = valides
        }
        for (k in clesOrdresList) {
            for ((machine, cle) in k.cles) {
                val p = Place(k.organisation, k.zone, k.groupe, machine)
                val accordsEligibles = k.accords[machine].orEmpty().filter { it.cle != k.cleSignataire }
                val estAccordee = accordsEligibles.any { it.empreinte !in accordsMorts && admise(k.organisation, k.zone, it) }
                val attrOk = k.groupe == null || Triple(
                    k.zone,
                    "${k.organisation}/${k.groupe}",
                    IdentifiantsZone.separerNumero(machine).first,
                ) in telephonesAttribues
                if (estAccordee && attrOk) {
                    clesOrdresAccordees[p] = cle to k.signataire
                } else if (attrOk) {
                    clesEnAttente += p
                }
            }
        }
    }

    private fun places(zone: String, groupeQualifie: String, origine: String): Pair<Place, Place> {
        val org = groupeQualifie.substringBefore('/')
        val grpNom = groupeQualifie.substringAfter('/')
        return Place(org, zone, null, origine) to Place(org, zone, grpNom, origine)
    }

    private fun brule(zone: String, groupeQualifie: String, origine: String): Long {
        val (pZone, pGrp) = places(zone, groupeQualifie, origine)
        return maxOf(brules[pZone] ?: 0L, brules[pGrp] ?: 0L)
    }

    private fun suspendu(zone: String, groupeQualifie: String, origine: String): Boolean {
        val (pZone, pGrp) = places(zone, groupeQualifie, origine)
        return pZone in suspendus || pGrp in suspendus
    }

    fun admise(organisation: String, zone: String, accord: AccordSigne): Boolean {
        val r = reglages[organisation to zone] ?: return false
        if (accord.empreinte in r.decisions) return true
        val cle = accord.cle ?: return false
        val enRegle = clesEnRegleParLieu[organisation to zone].orEmpty()
        return cle in enRegle && enRegle[cle] == null
    }

    fun exigerCleOrdres(zone: String, machine: String, groupeQualifie: String, empreinte: String) {
        val (pZone, pGrp) = places(zone, groupeQualifie, machine)
        val duCtrl = clesOrdresAccordees[pZone]?.first
        val duGrp = clesOrdresAccordees[pGrp]?.first
        if ((duCtrl ?: duGrp) == empreinte) return
        if (duGrp == empreinte) {
            LectureStricteProtocole.refus(
                "le contrôleur nomme encore une autre clé ; il doit retirer ce téléphone de son document",
                "cle_ordres_inconnue",
            )
        }
        LectureStricteProtocole.refus(
            "clé d'ordres sans accord : en attente de l'accord d'un administrateur",
            "cle_ordres_inconnue",
        )
    }

    fun statutCleOrdres(zone: String, machine: String, groupeQualifie: String, empreinte: String): StatutCleOrdres {
        return try {
            exigerCleOrdres(zone, machine, groupeQualifie, empreinte)
            StatutCleOrdres.ACCORDEE
        } catch (_: ErreurFederationProtocole) {
            StatutCleOrdres.EN_ATTENTE_ACCORD_ADMINISTRATEUR
        }
    }

    companion object {
        fun enVigueur(
            documentsIdentifiantsBruts: List<String>,
            reglagesBruts: List<String>,
            clesOrdresBruts: List<String>,
            confiance: ConfianceLocale,
            maintenant: Instant,
            telephonesAttribues: Set<Triple<String, String, String>> = emptySet(),
            accordsMorts: Set<String> = emptySet(),
        ): Pair<RegistreIdentifiants, Map<String, ErreurFederationProtocole>> {
            val ecartes = linkedMapOf<String, ErreurFederationProtocole>()
            val ids = mutableListOf<DocumentIdentifiants>()
            for (b in documentsIdentifiantsBruts) {
                try {
                    ids += ClesOrdres.verifierIdentifiants(b, confiance, maintenant)
                } catch (e: ErreurFederationProtocole) {
                    ecartes[b] = e
                }
            }
            val regs = mutableListOf<DocumentReglages>()
            for (b in reglagesBruts) {
                try {
                    regs += ClesOrdres.verifierReglages(b, confiance, maintenant)
                } catch (e: ErreurFederationProtocole) {
                    ecartes[b] = e
                }
            }
            val cles = mutableListOf<DocumentClesOrdres>()
            for (b in clesOrdresBruts) {
                try {
                    cles += ClesOrdres.verifierClesOrdres(b, confiance, maintenant)
                } catch (e: ErreurFederationProtocole) {
                    ecartes[b] = e
                }
            }
            return RegistreIdentifiants(ids, regs, cles, telephonesAttribues, accordsMorts) to ecartes
        }
    }
}
