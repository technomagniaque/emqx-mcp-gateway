package ca.technomagniaque.agentbus.federation

import ca.technomagniaque.agentbus.bus.CanonicalJson
import java.security.MessageDigest
import java.time.Instant

/** Paire transmise sur `descente` dans `revocations_de_panne` (§ 7, § 12). */
data class PaireRevocationPanne(
    val acte: String,
    val liste: String,
)

data class SuccesseurPanne(
    val nom: String,
    val adresse: AdresseStricte,
)

data class ReglePanne(
    val arbitre: String,
    val delaiSec: Long,
    val dureeSec: Long,
    val complet: Boolean,
)

data class SuccessionPanne(
    val organisation: String,
    val zone: String,
    val version: Long,
    val emis: Instant,
    val primaire: SuccesseurPanne?,
    val secondaire: SuccesseurPanne?,
    val panne: ReglePanne?,
    val empreinte: String,
)

data class ActeRelaisPanne(
    val organisation: String,
    val zone: String,
    val version: Long,
    val emis: Instant,
    val succession: SuccessionPanne,
    val rang: String,
    val mandat: Long,
    val debut: Instant,
    val fin: Instant,
    val texteSuccession: String,
    val certPem: String,
    val empreinte: String,
) {
    val successeur: SuccesseurPanne
        get() = (if (rang == RelaisPanne.RANG_PRIMAIRE) succession.primaire else succession.secondaire)
            ?: LectureStricteProtocole.refus("la succession ne nomme personne à ce rang", "champ_invalide")
}

/**
 * Vérification stricte des listes de révocation signées pendant une panne du contrôleur principal (§ 12).
 *
 * Sans accès aux réglages de la zone sur le téléphone, toute liste acceptée via un acte de relais
 * est appliquée en pouvoir limité (`dePanne = true`, `limitee = true`) : elle ne révoque que des
 * agents et téléphones, jamais un contrôleur, un secours, un groupe entier ni une AC.
 */
object RelaisPanne {
    const val RANG_PRIMAIRE = "primaire"
    const val RANG_SECONDAIRE = "secondaire"
    const val MAX_LISTES_DE_PANNE = 64
    private const val MAX_CORPS_SUCCESSION = 64 * 1024
    private const val MAX_DOCUMENT_SUCCESSION = 512 * 1024
    private const val MAX_CORPS_ACTE = 4096
    private const val MAX_ACTE = MAX_DOCUMENT_SUCCESSION + 64 * 1024
    private const val DUREE_SEMAINE_S = 7L * 86_400L
    private const val MAX_SIGNATURES = 4
    private const val MAX_ACCORDS = 16
    private val PREFIXE_SUCCESSION = "agentbus-succession-v1\n".toByteArray(Charsets.UTF_8)
    private val PREFIXE_ACTE = "agentbus-relais-v1\n".toByteArray(Charsets.UTF_8)
    private val PREFIXE_REVOCATIONS = "agentbus-revocations-v1\n".toByteArray(Charsets.UTF_8)
    private val CLES_SUCCESSION_DOC = setOf("corps", "signatures", "accords")
    private val CLES_SUCCESSION_CORPS = setOf(
        "v", "organisation", "zone", "version", "emis", "primaire", "secondaire", "panne",
    )
    private val CLES_SUCCESSEUR = setOf("nom", "adresse")
    private val CLES_PANNE = setOf("arbitre", "delai", "duree", "pouvoirs")
    private val CLES_SIGNATURE_DOC = setOf("role", "organisation", "cert_pem", "sig")
    private val CLES_ACTE_DOC = setOf("corps", "cert_pem", "sig", "succession")
    private val CLES_ACTE_CORPS = setOf(
        "v", "organisation", "zone", "version", "emis", "succession", "rang", "mandat", "debut", "fin",
    )
    private val CLES_REV_DOC = setOf("corps", "cert_pem", "sig")
    private val CLES_PAIRE = setOf("acte", "liste")

    private fun sha256Hex(texte: String): String =
        MessageDigest.getInstance("SHA-256").digest(texte.toByteArray(Charsets.UTF_8))
            .joinToString("") { "%02x".format(it) }

    private fun lireDuree(valeur: Any?, minS: Long, nom: String): Long {
        val sec = LectureStricteProtocole.entierPositif(valeur, nom)
        if (sec < minS || sec > DUREE_SEMAINE_S) {
            LectureStricteProtocole.refus("$nom : durée hors bornes ($minS..$DUREE_SEMAINE_S s)", "champ_invalide")
        }
        return sec
    }

    private fun lireSuccesseur(valeur: Any?, nom: String): SuccesseurPanne {
        val c = LectureStricteProtocole.exigerChampsExacts(valeur, CLES_SUCCESSEUR, nom)
        val nomOrig = LectureStricteProtocole.machineOrigine(c["nom"], "$nom.nom")
        val adr = LectureStricteProtocole.lireAdresseStricte(c["adresse"], "$nom.adresse")
        LectureStricteProtocole.machineOrigine(adr.machine, "$nom.adresse")
        return SuccesseurPanne(nomOrig, adr)
    }

    private fun lireReglePanne(valeur: Any?, nom: String): ReglePanne {
        val c = LectureStricteProtocole.exigerChampsExacts(valeur, CLES_PANNE, nom)
        val arbitre = LectureStricteProtocole.chaine(c["arbitre"], 200, "$nom.arbitre")
        LectureStricteProtocole.lireCnMembre(arbitre, setOf(TypeMembre.PASSERELLE))
        val delai = lireDuree(c["delai"], 60L, "$nom.delai")
        val duree = lireDuree(c["duree"], 300L, "$nom.duree")
        val pouvoirs = when (c["pouvoirs"]) {
            "complet" -> true
            "limite" -> false
            else -> LectureStricteProtocole.refus("$nom.pouvoirs : pouvoirs inconnus", "champ_invalide")
        }
        return ReglePanne(arbitre, delai, duree, pouvoirs)
    }

    fun lireSuccession(brut: String): SuccessionPanne {
        val doc = LectureStricteProtocole.exigerChampsExacts(
            LectureStricteProtocole.lireObjetJsonStrict(brut, MAX_DOCUMENT_SUCCESSION),
            CLES_SUCCESSION_DOC,
            "succession",
        )
        val corps = LectureStricteProtocole.chaine(doc["corps"], MAX_CORPS_SUCCESSION, "succession.corps")
        val sigs = doc["signatures"] as? List<*>
            ?: LectureStricteProtocole.refus("succession.signatures : liste attendue", "champ_invalide")
        if (sigs.isEmpty() || sigs.size > MAX_SIGNATURES) {
            LectureStricteProtocole.refus("succession.signatures : 1 à $MAX_SIGNATURES signatures attendues", "champ_invalide")
        }
        val accords = doc["accords"] as? List<*>
            ?: LectureStricteProtocole.refus("succession.accords : liste attendue", "champ_invalide")
        if (accords.size > MAX_ACCORDS) {
            LectureStricteProtocole.refus("succession.accords : trop d'accords", "champ_invalide")
        }
        val c = LectureStricteProtocole.exigerChampsExacts(
            LectureStricteProtocole.lireObjetJsonStrict(corps, MAX_CORPS_SUCCESSION),
            CLES_SUCCESSION_CORPS,
            "succession.corps",
        )
        LectureStricteProtocole.version1(c["v"], "succession.v")
        val organisation = LectureStricteProtocole.identifiant(c["organisation"], "succession.organisation")
        val zone = LectureStricteProtocole.identifiant(c["zone"], "succession.zone")
        val version = LectureStricteProtocole.entierPositif(c["version"], "succession.version")
        val emis = LectureStricteProtocole.dateUtcStrict(c["emis"], "succession.emis")
        val primaire = c["primaire"]?.let { lireSuccesseur(it, "succession.primaire") }
        val secondaire = c["secondaire"]?.let { lireSuccesseur(it, "succession.secondaire") }
        val panne = c["panne"]?.let { lireReglePanne(it, "succession.panne") }
        if (secondaire != null && (primaire == null || primaire.nom == secondaire.nom)) {
            LectureStricteProtocole.refus("un secondaire suppose un primaire différent de lui", "champ_invalide")
        }
        if (panne != null && primaire == null) {
            LectureStricteProtocole.refus("sans successeur, aucun relais n'est possible en cas de panne", "champ_invalide")
        }
        return SuccessionPanne(organisation, zone, version, emis, primaire, secondaire, panne, sha256Hex(corps))
    }

    private fun verifierCertificatAvecRepliEmission(
        confiance: ConfianceLocale,
        certPem: String,
        organisation: String,
        maintenant: Instant,
        emis: Instant,
        document: String? = null,
        permettreExpire: Boolean = true,
    ): CertificatMembreVerifie = try {
        confiance.verifierCertificat(certPem, organisation, maintenant, document = document)
    } catch (e: ErreurFederationProtocole) {
        if (!permettreExpire || e.code != "certificat_expire" || emis.isAfter(maintenant)) throw e
        confiance.verifierCertificat(certPem, organisation, emis, document = document)
    }

    private fun verifierSuccession(
        brut: String,
        confiance: ConfianceLocale,
        maintenant: Instant,
        permettreExpire: Boolean = false,
    ): SuccessionPanne {
        val doc = LectureStricteProtocole.exigerChampsExacts(
            LectureStricteProtocole.lireObjetJsonStrict(brut, MAX_DOCUMENT_SUCCESSION),
            CLES_SUCCESSION_DOC,
            "succession",
        )
        val s = lireSuccession(brut)
        val corps = LectureStricteProtocole.chaine(doc["corps"], MAX_CORPS_SUCCESSION, "succession.corps")
        confiance.exigerGestion(s.organisation, s.zone)
        val sigs = doc["signatures"] as List<*>
        if (sigs.size != 1) {
            LectureStricteProtocole.refus("seul le contrôleur principal signe sa succession", "succession_non_signee")
        }
        val sigObj = LectureStricteProtocole.exigerChampsExacts(sigs[0], CLES_SIGNATURE_DOC, "succession.signatures[0]")
        val sigOrg = LectureStricteProtocole.identifiant(sigObj["organisation"], "succession.signatures[0].organisation")
        if (sigOrg != s.organisation) {
            LectureStricteProtocole.refus("seule l'organisation concernée signe cette succession", "champ_invalide")
        }
        val certPem = LectureStricteProtocole.chaine(sigObj["cert_pem"], LectureStricteProtocole.MAX_CERT_PEM, "succession.cert_pem")
        val sig = LectureStricteProtocole.base64Strict(sigObj["sig"], LectureStricteProtocole.MAX_SIGNATURE, "succession.sig")
        val cert = verifierCertificatAvecRepliEmission(
            confiance = confiance,
            certPem = certPem,
            organisation = s.organisation,
            maintenant = maintenant,
            emis = s.emis,
            document = s.empreinte,
            permettreExpire = permettreExpire,
        )
        if (cert.cn != "controleur-${s.zone}") {
            LectureStricteProtocole.refus("seul le contrôleur principal nomme ses successeurs", "succession_non_signee")
        }
        ConfianceLocale.verifierSignatureEcdsa(cert.clePublique, sig, PREFIXE_SUCCESSION + corps.toByteArray(Charsets.UTF_8))
        LectureStricteProtocole.controlerDates(s.emis, maintenant, s.version)
        return s
    }

    fun verifierActe(
        brut: String,
        confiance: ConfianceLocale,
        maintenant: Instant,
        termine: Boolean = true,
    ): ActeRelaisPanne {
        val doc = LectureStricteProtocole.exigerChampsExacts(
            LectureStricteProtocole.lireObjetJsonStrict(brut, MAX_ACTE),
            CLES_ACTE_DOC,
            "acte de relais",
        )
        val corps = LectureStricteProtocole.chaine(doc["corps"], MAX_CORPS_ACTE, "acte.corps")
        val certPem = LectureStricteProtocole.chaine(doc["cert_pem"], LectureStricteProtocole.MAX_CERT_PEM, "acte.cert_pem")
        val sig = LectureStricteProtocole.base64Strict(doc["sig"], LectureStricteProtocole.MAX_SIGNATURE, "acte.sig")
        val texteSuccession = LectureStricteProtocole.chaine(doc["succession"], MAX_DOCUMENT_SUCCESSION, "acte.succession")

        val c = LectureStricteProtocole.exigerChampsExacts(
            LectureStricteProtocole.lireObjetJsonStrict(corps, MAX_CORPS_ACTE),
            CLES_ACTE_CORPS,
            "acte.corps",
        )
        LectureStricteProtocole.version1(c["v"], "acte.v")
        val organisation = LectureStricteProtocole.identifiant(c["organisation"], "acte.organisation")
        val zone = LectureStricteProtocole.identifiant(c["zone"], "acte.zone")
        val version = LectureStricteProtocole.entierPositif(c["version"], "acte.version")
        val emis = LectureStricteProtocole.dateUtcStrict(c["emis"], "acte.emis")
        val successionEmp = LectureStricteProtocole.empreinteSha256(c["succession"], "acte.succession")
        val rang = c["rang"] as? String
        if (rang != RANG_PRIMAIRE && rang != RANG_SECONDAIRE) {
            LectureStricteProtocole.refus("acte.rang : rang inconnu", "champ_invalide")
        }
        val mandat = LectureStricteProtocole.entierPositif(c["mandat"], "acte.mandat")
        val debut = LectureStricteProtocole.dateUtcStrict(c["debut"], "acte.debut")
        val fin = LectureStricteProtocole.dateUtcStrict(c["fin"], "acte.fin")

        val s = verifierSuccession(texteSuccession, confiance, maintenant, permettreExpire = termine)
        if (successionEmp != s.empreinte || organisation != s.organisation || zone != s.zone) {
            LectureStricteProtocole.refus("l'acte cite une autre succession que celle qu'il apporte", "champ_invalide")
        }
        val regle = s.panne
            ?: LectureStricteProtocole.refus("cette succession ne prévoit aucun relais en cas de panne", "relais_non_prevu")
        if (debut.isAfter(emis) || !emis.isBefore(fin) || fin.isAfter(emis.plusSeconds(regle.dureeSec))) {
            LectureStricteProtocole.refus("un acte commence avant sa date et ne dépasse pas la durée prévue", "champ_invalide")
        }
        if (mandat == 1L) {
            LectureStricteProtocole.refus("le premier mandat est celui du principal", "champ_invalide")
        }
        val acte = ActeRelaisPanne(
            organisation = organisation,
            zone = zone,
            version = version,
            emis = emis,
            succession = s,
            rang = rang,
            mandat = mandat,
            debut = debut,
            fin = fin,
            texteSuccession = texteSuccession,
            certPem = certPem,
            empreinte = sha256Hex(corps),
        )
        // Vérifie que le rang existe dans la succession.
        acte.successeur

        confiance.exigerGestion(organisation, zone)
        val cert = verifierCertificatAvecRepliEmission(
            confiance = confiance,
            certPem = certPem,
            organisation = organisation,
            maintenant = maintenant,
            emis = emis,
            permettreExpire = termine,
        )
        if (cert.cn != regle.arbitre) {
            LectureStricteProtocole.refus(
                "seule la passerelle arbitre que nomme la succession signe un acte",
                "relais_non_signe",
            )
        }
        ConfianceLocale.verifierSignatureEcdsa(cert.clePublique, sig, PREFIXE_ACTE + corps.toByteArray(Charsets.UTF_8))
        LectureStricteProtocole.controlerDates(emis, maintenant, version, mandat)
        if (!maintenant.isBefore(fin) && !termine) {
            LectureStricteProtocole.refus("acte de relais terminé", "relais_termine")
        }
        return acte
    }

    fun verifierPaire(
        paire: PaireRevocationPanne,
        confiance: ConfianceLocale,
        maintenant: Instant,
    ): ListeRevocations {
        val acte = verifierActe(paire.acte, confiance, maintenant, termine = true)
        val env = LectureStricteProtocole.exigerChampsExacts(
            LectureStricteProtocole.lireObjetJsonStrict(paire.liste, Revocations.MAX_REVOCATIONS),
            CLES_REV_DOC,
            "liste de révocation de panne",
        )
        val corps = LectureStricteProtocole.chaine(env["corps"], Revocations.MAX_REVOCATIONS, "liste.corps")
        val certPem = LectureStricteProtocole.chaine(env["cert_pem"], LectureStricteProtocole.MAX_CERT_PEM, "liste.cert_pem")
        val sig = LectureStricteProtocole.base64Strict(env["sig"], LectureStricteProtocole.MAX_SIGNATURE, "liste.sig")
        val lue = Revocations.lireCorps(corps)

        if (lue.organisation != acte.organisation ||
            lue.pourZone != acte.zone ||
            lue.mandat != acte.mandat ||
            lue.emis.isBefore(acte.debut) ||
            !lue.emis.isBefore(acte.fin)
        ) {
            LectureStricteProtocole.refus(
                "cette liste n'a pas été signée pendant l'acte qui l'accompagne",
                "revocations_hors_relais",
            )
        }

        val cert = verifierCertificatAvecRepliEmission(
            confiance = confiance,
            certPem = certPem,
            organisation = lue.organisation,
            maintenant = maintenant,
            emis = lue.emis,
            document = lue.empreinte,
            permettreExpire = true,
        )
        if (cert.membre.type != TypeMembre.SOUSCONTROLEUR ||
            IdentifiantsZone.separerNumero(cert.membre.nom).first != acte.successeur.nom
        ) {
            LectureStricteProtocole.refus(
                "seul le successeur désigné par l'acte de relais signe cette liste",
                "revocations_non_signees",
            )
        }
        ConfianceLocale.verifierSignatureEcdsa(cert.clePublique, sig, PREFIXE_REVOCATIONS + corps.toByteArray(Charsets.UTF_8))
        LectureStricteProtocole.controlerDates(lue.emis, maintenant, lue.version, lue.mandat)
        // Pouvoir strictement limité : aucun groupe, document gardé ni levée de liste, ni révocation d'autorité.
        return lue.copy(
            groupes = emptySet(),
            documentsGardes = emptySet(),
            listesLevees = emptySet(),
            signataire = cert.cn,
            limitee = true,
        )
    }

    fun lirePaires(valeur: Any?): List<PaireRevocationPanne> {
        val raw = valeur as? List<*> ?: LectureStricteProtocole.refus("revocations_de_panne : liste attendue", "champ_invalide")
        if (raw.size > MAX_LISTES_DE_PANNE) {
            LectureStricteProtocole.refus("revocations_de_panne : $MAX_LISTES_DE_PANNE éléments au plus", "champ_invalide")
        }
        return raw.mapIndexed { i, item ->
            val obj = LectureStricteProtocole.exigerChampsExacts(item, CLES_PAIRE, "revocations_de_panne[$i]")
            PaireRevocationPanne(
                acte = LectureStricteProtocole.chaine(obj["acte"], MAX_ACTE, "revocations_de_panne[$i].acte"),
                liste = LectureStricteProtocole.chaine(obj["liste"], Revocations.MAX_REVOCATIONS, "revocations_de_panne[$i].liste"),
            )
        }
    }

    /**
     * A118 : lit `revocations_de_panne` élément par élément sans rejeter les bonnes paires ni les bonnes
     * listes normales si une entrée est mal formée ou si plus de [MAX_LISTES_DE_PANNE] entrées sont fournies.
     */
    fun lirePairesTolerant(valeur: Any?): Pair<List<PaireRevocationPanne>, List<ErreurFederationProtocole>> {
        val raw = valeur as? List<*>
            ?: return emptyList<PaireRevocationPanne>() to listOf(
                ErreurFederationProtocole("champ_invalide", "revocations_de_panne : liste attendue"),
            )
        val valides = mutableListOf<PaireRevocationPanne>()
        val erreurs = mutableListOf<ErreurFederationProtocole>()
        val limite = minOf(raw.size, MAX_LISTES_DE_PANNE)
        for (i in 0 until limite) {
            try {
                val obj = LectureStricteProtocole.exigerChampsExacts(raw[i], CLES_PAIRE, "revocations_de_panne[$i]")
                valides += PaireRevocationPanne(
                    acte = LectureStricteProtocole.chaine(obj["acte"], MAX_ACTE, "revocations_de_panne[$i].acte"),
                    liste = LectureStricteProtocole.chaine(obj["liste"], Revocations.MAX_REVOCATIONS, "revocations_de_panne[$i].liste"),
                )
            } catch (e: ErreurFederationProtocole) {
                erreurs += e
            }
        }
        if (raw.size > MAX_LISTES_DE_PANNE) {
            erreurs += ErreurFederationProtocole(
                "champ_invalide",
                "revocations_de_panne : $MAX_LISTES_DE_PANNE éléments au plus (${raw.size} reçus, excédent ignoré)",
            )
        }
        return valides to erreurs
    }

    fun appliquer(
        base: ConfianceLocale,
        paires: Iterable<PaireRevocationPanne>,
        maintenant: Instant,
    ): Pair<ConfianceLocale, Map<PaireRevocationPanne, ErreurFederationProtocole>> {
        var conf = base
        val ecartees = linkedMapOf<PaireRevocationPanne, ErreurFederationProtocole>()
        for (paire in paires.distinct()) {
            val liste = try {
                verifierPaire(paire, base, maintenant)
            } catch (e: ErreurFederationProtocole) {
                ecartees[paire] = e
                continue
            }
            conf = conf.avecRevocations(
                organisation = liste.organisation,
                signataire = liste.signataire,
                revoques = liste.revoques,
                groupes = emptySet(),
                gardes = emptySet(),
                pourZone = "${liste.pourZone}/panne/${liste.empreinte}",
                agit = true,
                limitee = true,
                dePanne = true,
            )
        }
        return conf to ecartees
    }

    fun clePaire(liste: ListeRevocations): String =
        "panne/${liste.organisation}/${liste.pourZone}/${liste.mandat}/${liste.empreinte}"

    fun serialiserPourStockage(paires: Map<String, PaireRevocationPanne>): Map<String, Map<String, String>> =
        paires.entries.associate { (k, p) ->
            k to linkedMapOf("acte" to p.acte, "liste" to p.liste)
        }

    fun deserialiserDepuisStockage(raw: Any?): LinkedHashMap<String, PaireRevocationPanne> {
        val obj = raw as? Map<*, *> ?: throw IllegalArgumentException("champ 'pannes' invalide")
        val out = linkedMapOf<String, PaireRevocationPanne>()
        for ((k, v) in obj) {
            if (k !is String || v !is Map<*, *> || v.keys != CLES_PAIRE) {
                throw IllegalArgumentException("entrée 'pannes' invalide")
            }
            val acte = v["acte"] as? String ?: throw IllegalArgumentException("acte manquant dans 'pannes'")
            val liste = v["liste"] as? String ?: throw IllegalArgumentException("liste manquante dans 'pannes'")
            out[k] = PaireRevocationPanne(acte, liste)
        }
        return out
    }

    @Suppress("unused")
    private fun canonique(o: Map<String, Any?>): String = CanonicalJson.compact(o)
}
