package ca.technomagniaque.agentbus.federation

import ca.technomagniaque.agentbus.bus.CanonicalJson
import ca.technomagniaque.agentbus.crypto.KeyAliases
import java.security.MessageDigest
import java.security.Signature
import java.security.cert.X509Certificate
import java.time.Instant
import java.util.Base64

data class MessageEnveloppe(
    val id: String,
    val zoneOrigine: String,
    val organisation: String,
    val zoneDestination: String,
    val nature: String,
    val sujet: String,
    val de: AdresseStricte,
    val vers: AdresseStricte,
    val texte: String,
    val fil: String?,
    val reponseA: String?,
    val donnees: Any?,
    val emis: Instant,
    val expire: Instant,
)

data class SautEnveloppe(
    val passerelle: String,
    val organisation: String,
    val suivant: String,
    val horodatage: Instant,
) {
    val nom: String get() = "$organisation/$passerelle"
}

data class EnveloppeVerifiee(
    val message: MessageEnveloppe,
    val auteur: CertificatMembreVerifie?,
    val chemin: List<SautEnveloppe>,
    val origineVerifiee: Boolean,
) {
    fun etiquetteOrigine(): String =
        if (origineVerifiee) "origine vérifiée" else EnveloppeMessage.TEXTE_ORIGINE_INCONNUE
}

data class AvisRefusPasserelle(
    val id: String?,
    val code: String,
    val raison: String,
) {
    fun estPassager(): Boolean = code in PASSAGERS

    /**
     * Si l'avis est `identifiant_perime` et annonce un remplaçant (`... remplacé par <nom>`),
     * vérifie qu'il s'agit bien d'un remplaçant de même nom d'origine que [adresseActuelle]
     * et retourne le nouveau nom de machine (`<nom>.rN`), sinon `null` (A63).
     */
    fun remplacantProposePour(adresseActuelle: String): String? {
        if (code != "identifiant_perime") return null
        val match = REMPLACANT_RE.find(raison) ?: return null
        val nouveauNom = runCatching { IdentifiantsZone.validerNomMachine(match.groupValues[1]) }.getOrNull()
            ?: return null
        val actuelHost = runCatching { ca.technomagniaque.agentbus.bus.Addressing.parseAddress(adresseActuelle).host }.getOrNull()
            ?: return null
        val origActuel = runCatching { IdentifiantsZone.separerNumero(actuelHost).first }.getOrNull() ?: return null
        val origNouveau = runCatching { IdentifiantsZone.separerNumero(nouveauNom).first }.getOrNull() ?: return null
        return if (nouveauNom != actuelHost && origActuel == origNouveau) nouveauNom else null
    }

    fun messageLisible(): String {
        val ref = id ?: "sans référence"
        return when {
            code == "non_lu" ->
                "Lecture non confirmée ($ref) : le message a expiré dans l'autre zone sans accusé du destinataire."
            code == "rejeu" ->
                "Message déjà pris en charge ($ref) : doublon ignoré."
            code == "cle_ordres_inconnue" ->
                "Clé d'ordres en attente de l'accord d'un administrateur ($ref) : aucun administrateur de la zone n'a encore confirmé votre clé d'ordres."
            code == "service_en_reprise" ->
                "Passerelle en reprise ($ref) : refus passager, le service redémarre — le message reste en attente et sera représenté."
            code == "identifiant_perime" ->
                "Identifiant remplacé ($ref) : ${raison.ifBlank { "cet identifiant n'est plus valable" }}."
            code == "identifiant_suspendu" ->
                "Identifiant suspendu temporairement ($ref) : le message ne peut pas partir pour l'instant."
            estPassager() ->
                "En attente de remise ($ref) [$code] : $raison (le message reste en attente)."
            else ->
                "Message non remis ($ref) [$code] : $raison"
        }
    }

    companion object {
        private val REMPLACANT_RE = Regex("remplac[eé]\\s+par\\s+([a-z0-9._-]+)", RegexOption.IGNORE_CASE)
        val PASSAGERS: Set<String> = setOf(
            "file_pleine",
            "debit_depasse",
            "droits_absents",
            "droits_refuses",
            "identifiant_non_attribue",
            "identifiant_indetermine",
            "cle_ordres_inconnue",
            "destinataire_refuse",
            "service_en_reprise",
        )
        private val CLES_RACINE = setOf("v", "avis")
        private val CLES_AVIS = setOf("id", "code", "raison")

        /** Retourne `null` si ce JSON n'est pas un avis passerelle, ou l'avis validé strictement. */
        fun analyserOuNull(brut: String): AvisRefusPasserelle? {
            val obj = try {
                LectureStricteProtocole.lireObjetJsonStrict(brut, LectureStricteProtocole.MAX_ENVELOPPE)
            } catch (_: Exception) {
                return null
            }
            if (!obj.containsKey("avis")) return null
            val racine = LectureStricteProtocole.exigerChampsExacts(obj, CLES_RACINE, "avis")
            LectureStricteProtocole.version1(racine["v"], "avis.v")
            val corps = LectureStricteProtocole.exigerChampsExacts(racine["avis"], CLES_AVIS, "avis.avis")
            val rawId = corps["id"]
            val id = if (rawId == null) null else LectureStricteProtocole.messageId(rawId, "avis.id")
            val code = LectureStricteProtocole.identifiant(corps["code"], "avis.code")
            val raison = LectureStricteProtocole.chaine(corps["raison"], 1024, "avis.raison")
            return AvisRefusPasserelle(id = id, code = code, raison = raison)
        }
    }
}

/**
 * Enveloppe de fédération § 4 (`{"v":1,"corps":"...","signature":{...},"chemin":[...]}`) :
 * - le téléphone signe et garde la chaîne `corps` exacte, sans modification ultérieure ni ajout dans `donnees` ;
 * - à l'envoi, `chemin: []` ; donnée signée par la clé TLS, ordre signé par la clé d'ordres (biométrie) ;
 * - à la réception (« Chez le téléphone » + « Refus communs » + anti-rejeu sur disque).
 */
object EnveloppeMessage {
    const val TEXTE_ORIGINE_INCONNUE = "attesté par ta passerelle, signature d'origine non vérifiée"
    const val DUREE_DEFAUT_S = 300L
    private const val PREFIXE_MESSAGE = "agentbus-message-v1\n"
    private const val PREFIXE_SAUT = "agentbus-saut-v1\n"

    private val CLES_ENVELOPPE = setOf("v", "corps", "signature", "chemin")
    private val CLES_SIGNATURE = setOf("cert_pem", "sig")
    private val CLES_SAUT_OBJET = setOf("saut", "cert_pem", "sig")
    private val CLES_SAUT = setOf("passerelle", "organisation", "suivant", "horodatage")
    private val CLES_CORPS = setOf(
        "v", "id", "zone_origine", "organisation", "zone_destination", "nature",
        "sujet", "de", "vers", "texte", "fil", "reponse_a", "donnees", "emis", "expire",
    )

    private data class SautBrut(val texte: String, val certPem: String, val sig: ByteArray)
    private data class EnveloppeBrute(val corps: String, val certPem: String, val sig: ByteArray, val chemin: List<SautBrut>)

    fun octetsMessage(corpsBrut: String): ByteArray =
        (PREFIXE_MESSAGE + corpsBrut).toByteArray(Charsets.UTF_8)

    /** Extrait `<organisation>/<zone_origine>/<id>` si le brut est une enveloppe valide minimalement, ou `null`. */
    fun extraireCleRejeuOuNull(brut: String): String? = runCatching {
        val c = LectureStricteProtocole.exigerChampsExacts(
            LectureStricteProtocole.lireObjetJsonStrict(brut, LectureStricteProtocole.MAX_ENVELOPPE),
            CLES_ENVELOPPE,
            "enveloppe",
        )
        val corps = LectureStricteProtocole.chaine(c["corps"], LectureStricteProtocole.MAX_ENVELOPPE, "enveloppe.corps")
        val corpsObj = LectureStricteProtocole.lireObjetJsonStrict(corps, LectureStricteProtocole.MAX_ENVELOPPE)
        val org = LectureStricteProtocole.identifiant(corpsObj["organisation"], "organisation")
        val zoneOrig = LectureStricteProtocole.identifiant(corpsObj["zone_origine"], "zone_origine")
        val id = LectureStricteProtocole.messageId(corpsObj["id"], "id")
        RegistreAntiRejeu.cleRejeu(org, zoneOrig, id)
    }.getOrNull()

    fun octetsSaut(corpsBrut: String, signaturePrecedenteDer: ByteArray, sautBrut: String): ByteArray {
        val digest = MessageDigest.getInstance("SHA-256")
        val hashCorps = digest.digest(corpsBrut.toByteArray(Charsets.UTF_8)).joinToString("") { "%02x".format(it) }
        digest.reset()
        val hashSig = digest.digest(signaturePrecedenteDer).joinToString("") { "%02x".format(it) }
        return "$PREFIXE_SAUT$hashCorps\n$hashSig\n$sautBrut".toByteArray(Charsets.UTF_8)
    }

    /** Construit, signe et sérialise une enveloppe brute (`chemin: []`) prête pour `federation/v1/montee/<cn>`. */
    fun creerJson(
        champsSansVersion: Map<String, Any?>,
        certificat: X509Certificate,
        signature: Signature,
    ): String {
        val map = LinkedHashMap<String, Any?>()
        map["v"] = 1
        map.putAll(champsSansVersion)
        val corpsBrut = CanonicalJson.compact(map)
        lireCorpsStrict(corpsBrut)
        signature.update(octetsMessage(corpsBrut))
        val sigDer = signature.sign()
        val env = linkedMapOf<String, Any?>(
            "v" to 1,
            "corps" to corpsBrut,
            "signature" to linkedMapOf(
                "cert_pem" to certPem(certificat),
                "sig" to Base64.getEncoder().encodeToString(sigDer),
            ),
            "chemin" to emptyList<Any?>(),
        )
        val json = CanonicalJson.compact(env)
        if (json.toByteArray(Charsets.UTF_8).size > LectureStricteProtocole.MAX_ENVELOPPE) {
            LectureStricteProtocole.refus("message trop long pour changer de zone (60 Kio au plus)", "trop_gros")
        }
        return json
    }

    fun creerPourTelephone(
        id: String,
        zone: MaZone,
        zoneDestination: String = zone.zoneId,
        nature: String,
        sujet: String,
        de: AdresseStricte,
        vers: AdresseStricte,
        texte: String,
        fil: String? = null,
        reponseA: String? = null,
        donnees: Any? = null,
        certificat: X509Certificate,
        signature: Signature,
        maintenant: Instant = Instant.now(),
        dureeSecondes: Long = DUREE_DEFAUT_S,
    ): String {
        require(dureeSecondes in 1..LectureStricteProtocole.DUREE_MAX_S) {
            "durée hors bornes (1..${LectureStricteProtocole.DUREE_MAX_S} s)"
        }
        val cnCert = readCn(certificat)
        val estCleOrdres = cnCert == KeyAliases.cnOrdres(zone.identiteMachine)
        val estCleTls = cnCert == KeyAliases.cnTls(zone.identiteMachine)
        if (nature == "ordre") {
            if (zoneDestination != zone.zoneId) {
                LectureStricteProtocole.refus("un téléphone ne donne pas d'ordre à une autre zone", "signataire_refuse")
            }
            if (!estCleOrdres) {
                LectureStricteProtocole.refus("un ordre exige la clé matérielle d'ordres (biométrie)", "signataire_refuse")
            }
            val attenduCtrl = LectureStricteProtocole.lireAdresseStricte(zone.groupe.controleurAdresse, "controleur")
            if (!ZoneConfiance.adresseCorrespond(attenduCtrl, vers)) {
                LectureStricteProtocole.refus("un ordre va seulement au contrôleur concerné", "pas_controleur")
            }
        } else {
            if (!estCleTls) {
                LectureStricteProtocole.refus("une donnée est signée par la clé TLS du téléphone", "signataire_refuse")
            }
        }
        val emis = maintenant.truncatedTo(java.time.temporal.ChronoUnit.SECONDS)
        val expire = emis.plusSeconds(dureeSecondes)
        val champs = linkedMapOf<String, Any?>(
            "id" to id,
            "zone_origine" to zone.zoneId,
            "organisation" to zone.organisationId,
            "zone_destination" to zoneDestination,
            "nature" to nature,
            "sujet" to sujet,
            "de" to de.toString(),
            "vers" to vers.toString(),
            "texte" to texte,
            "fil" to fil,
            "reponse_a" to reponseA,
            "donnees" to donnees,
            "emis" to LectureStricteProtocole.ecrireDateUtc(emis),
            "expire" to LectureStricteProtocole.ecrireDateUtc(expire),
        )
        return creerJson(champs, certificat, signature)
    }

    fun lireCorpsStrict(corpsBrut: String): MessageEnveloppe {
        val obj = LectureStricteProtocole.lireObjetJsonStrict(corpsBrut, LectureStricteProtocole.MAX_ENVELOPPE)
        val c = LectureStricteProtocole.exigerChampsExacts(obj, CLES_CORPS, "corps")
        LectureStricteProtocole.version1(c["v"], "corps.v")
        return MessageEnveloppe(
            id = LectureStricteProtocole.messageId(c["id"], "corps.id"),
            zoneOrigine = LectureStricteProtocole.identifiant(c["zone_origine"], "corps.zone_origine"),
            organisation = LectureStricteProtocole.identifiant(c["organisation"], "corps.organisation"),
            zoneDestination = LectureStricteProtocole.identifiant(c["zone_destination"], "corps.zone_destination"),
            nature = LectureStricteProtocole.nature(c["nature"], "corps.nature"),
            sujet = LectureStricteProtocole.sujet(c["sujet"], "corps.sujet"),
            de = LectureStricteProtocole.lireAdresseStricte(c["de"], "corps.de"),
            vers = LectureStricteProtocole.lireAdresseStricte(c["vers"], "corps.vers"),
            texte = LectureStricteProtocole.chaine(c["texte"], LectureStricteProtocole.MAX_ENVELOPPE, "corps.texte", vide = true),
            fil = LectureStricteProtocole.facultatifChaine(c["fil"], 128, "corps.fil"),
            reponseA = c["reponse_a"]?.let { LectureStricteProtocole.messageId(it, "corps.reponse_a") },
            donnees = c["donnees"],
            emis = LectureStricteProtocole.dateUtcStrict(c["emis"], "corps.emis"),
            expire = LectureStricteProtocole.dateUtcStrict(c["expire"], "corps.expire"),
        )
    }

    /** Vérifie un dépôt brut (`chemin: []`) émis par un membre dans sa zone (ex. tests dépôt téléphone). */
    fun verifierDepot(
        brut: String,
        confiance: ConfianceLocale,
        zone: String,
        maintenant: Instant,
        telephone: String? = null,
        antiRejeu: RegistreAntiRejeu? = null,
    ): EnveloppeVerifiee {
        val b = lireBrut(brut)
        if (b.chemin.isNotEmpty()) {
            LectureStricteProtocole.refus("un dépôt n'a pas encore de chemin", "chemin_incoherent")
        }
        val m = lireCorpsStrict(b.corps)
        if (m.zoneOrigine != zone) {
            LectureStricteProtocole.refus("l'auteur n'appartient pas à cette zone", "zone_non_representee")
        }
        confiance.exigerGestion(m.organisation, m.zoneOrigine)
        val auteur = verifierSignatureAuteur(b, m, confiance, maintenant)
        verifierDates(m, maintenant)
        val attendu = if (auteur.membre.type == TypeMembre.TELEPHONE) {
            "${m.organisation}/${auteur.membre.cn}"
        } else null
        if (telephone != attendu) {
            LectureStricteProtocole.refus("un téléphone dépose ses propres messages, à sa passerelle", "deposant_incoherent")
        }
        antiRejeu?.verifierEtEnregistrer(m.organisation, m.zoneOrigine, m.id, m.expire, maintenant)
        return EnveloppeVerifiee(m, auteur, emptyList(), origineVerifiee = true)
    }

    /** Vérifie une enveloppe déjà en chemin reçue par un téléphone (« Chez le téléphone » + « Refus communs »). */
    fun verifierReceptionTelephone(
        brut: String,
        confiance: ConfianceLocale,
        moi: String,
        zone: String,
        deposant: String? = null,
        maintenant: Instant,
        antiRejeu: RegistreAntiRejeu? = null,
    ): EnveloppeVerifiee = verifierEnveloppe(
        brut = brut,
        confiance = confiance,
        moi = moi,
        zone = zone,
        deposant = deposant,
        maintenant = maintenant,
        antiRejeu = antiRejeu,
        restreintTelephone = true,
    )

    internal fun verifierPourTestVecteur(
        brut: String,
        confiance: ConfianceLocale,
        moi: String,
        zone: String?,
        deposant: String? = null,
        maintenant: Instant,
        antiRejeu: RegistreAntiRejeu? = null,
        versTelephone: Boolean = false,
    ): EnveloppeVerifiee = verifierEnveloppe(
        brut = brut,
        confiance = confiance,
        moi = moi,
        zone = zone,
        deposant = deposant,
        maintenant = maintenant,
        antiRejeu = antiRejeu,
        restreintTelephone = moi.substringAfter('/').startsWith("telephone-"),
        versTelephone = versTelephone,
    )

    private fun verifierEnveloppe(
        brut: String,
        confiance: ConfianceLocale,
        moi: String,
        zone: String?,
        deposant: String?,
        maintenant: Instant,
        antiRejeu: RegistreAntiRejeu?,
        restreintTelephone: Boolean,
        versTelephone: Boolean = false,
    ): EnveloppeVerifiee {
        val b = lireBrut(brut)
        val m = lireCorpsStrict(b.corps)
        val monOrganisation = moi.substringBefore('/')
        val monCn = moi.substringAfter('/', "")
        val permis = if (restreintTelephone) setOf(TypeMembre.TELEPHONE) else setOf(
            TypeMembre.TELEPHONE,
            TypeMembre.PASSERELLE,
            TypeMembre.CONNECTEUR,
            TypeMembre.AGENT,
            TypeMembre.CONTROLEUR,
            TypeMembre.SOUSCONTROLEUR,
        )
        val recepteur = LectureStricteProtocole.lireCnMembre(monCn, permis)
        val chezUnTelephone = recepteur.type == TypeMembre.TELEPHONE
        val cibleTelephone = if (recepteur.type == TypeMembre.PASSERELLE) versTelephone else chezUnTelephone
        if (recepteur.type != TypeMembre.PASSERELLE) {
            val zoneAttendue = if (chezUnTelephone) zone else recepteur.nom
            if (m.zoneDestination != zoneAttendue) {
                LectureStricteProtocole.refus("ce message n'est pas pour cette zone", "zone_non_representee")
            }
        }
        if (cibleTelephone && m.nature == "ordre") {
            LectureStricteProtocole.refus("un téléphone ne reçoit jamais d'ordre", "pas_controleur")
        }
        confiance.zone(m.zoneDestination)

        val auteur = if (chezUnTelephone) {
            auteurSiConnu(b, m, confiance, maintenant)
        } else {
            confiance.exigerGestion(m.organisation, m.zoneOrigine)
            verifierSignatureAuteur(b, m, confiance, maintenant)
        }
        verifierDates(m, maintenant)
        val sauts = verifierSauts(b, m, confiance, maintenant)
        verifierPremierSaut(sauts.first(), m, auteur, confiance)
        verifierForme(sauts, moi, deposant)

        if (restreintTelephone) {
            if (!sauts.last().nom.startsWith("$monOrganisation/passerelle-")) {
                LectureStricteProtocole.refus("un téléphone n'écoute que les passerelles de son organisation", "chemin_incoherent")
            }
            if (recepteur.nom != m.vers.machine) {
                LectureStricteProtocole.refus("ce message est destiné à un autre téléphone", "mauvais_destinataire")
            }
        }
        antiRejeu?.verifierEtEnregistrer(m.organisation, m.zoneOrigine, m.id, m.expire, maintenant)
        return EnveloppeVerifiee(m, auteur, sauts, origineVerifiee = auteur != null)
    }

    private fun lireBrut(brut: String): EnveloppeBrute {
        val c = LectureStricteProtocole.exigerChampsExacts(
            LectureStricteProtocole.lireObjetJsonStrict(brut, LectureStricteProtocole.MAX_ENVELOPPE),
            CLES_ENVELOPPE,
            "enveloppe",
        )
        LectureStricteProtocole.version1(c["v"], "enveloppe.v")
        val corps = LectureStricteProtocole.chaine(c["corps"], LectureStricteProtocole.MAX_ENVELOPPE, "enveloppe.corps")
        val s = LectureStricteProtocole.exigerChampsExacts(c["signature"], CLES_SIGNATURE, "signature")
        val certPem = LectureStricteProtocole.chaine(s["cert_pem"], LectureStricteProtocole.MAX_CERT_PEM, "signature.cert_pem")
        val sig = LectureStricteProtocole.base64Strict(s["sig"], LectureStricteProtocole.MAX_SIGNATURE, "signature.sig")
        val cheminRaw = c["chemin"] as? List<*>
            ?: LectureStricteProtocole.refus("enveloppe.chemin : liste attendue")
        if (cheminRaw.size > LectureStricteProtocole.MAX_SAUTS) {
            LectureStricteProtocole.refus("plus de ${LectureStricteProtocole.MAX_SAUTS} sauts", "trop_de_sauts")
        }
        val chemin = cheminRaw.mapIndexed { i, item ->
            val sb = LectureStricteProtocole.exigerChampsExacts(item, CLES_SAUT_OBJET, "enveloppe.chemin[$i]")
            SautBrut(
                texte = LectureStricteProtocole.chaine(sb["saut"], 1024, "enveloppe.chemin[$i].saut"),
                certPem = LectureStricteProtocole.chaine(sb["cert_pem"], LectureStricteProtocole.MAX_CERT_PEM, "enveloppe.chemin[$i].cert_pem"),
                sig = LectureStricteProtocole.base64Strict(sb["sig"], LectureStricteProtocole.MAX_SIGNATURE, "enveloppe.chemin[$i].sig"),
            )
        }
        return EnveloppeBrute(corps, certPem, sig, chemin)
    }

    private fun auteurSiConnu(
        b: EnveloppeBrute,
        m: MessageEnveloppe,
        confiance: ConfianceLocale,
        maintenant: Instant,
    ): CertificatMembreVerifie? {
        if (m.zoneOrigine in confiance.zones) {
            confiance.exigerGestion(m.organisation, m.zoneOrigine)
            return verifierSignatureAuteur(b, m, confiance, maintenant)
        }
        if (m.organisation in confiance.organisations) {
            verifierSignatureAuteur(b, m, confiance, maintenant)
        }
        return null
    }

    private fun adresseAvecOrigine(adresse: AdresseStricte): AdresseStricte =
        if (adresse.machine == "*") adresse
        else adresse.copy(machine = IdentifiantsZone.separerNumero(adresse.machine).first)

    private fun verifierSignatureAuteur(
        b: EnveloppeBrute,
        m: MessageEnveloppe,
        confiance: ConfianceLocale,
        maintenant: Instant,
    ): CertificatMembreVerifie {
        val auteur = confiance.verifierCertificat(b.certPem, m.organisation, maintenant)
        ConfianceLocale.verifierSignatureEcdsa(auteur.clePublique, b.sig, octetsMessage(b.corps))
        val membre = LectureStricteProtocole.lireCnMembre(auteur.cn, TypeMembre.CLIENTS)
        val coherent = if (membre.type == TypeMembre.CONTROLEUR) {
            val z = confiance.zones[m.zoneOrigine]
            membre.nom == m.zoneOrigine && (z == null || z.estControleur(adresseAvecOrigine(m.de), m.organisation))
        } else {
            membre.nom == m.de.machine
        }
        if (!coherent) {
            LectureStricteProtocole.refus("le certificat n'est pas celui de l'auteur annoncé", "auteur_incoherent")
        }
        if (m.nature == "ordre") {
            verifierOrdre(m, auteur, confiance)
        }
        return auteur
    }

    private fun verifierOrdre(m: MessageEnveloppe, auteur: CertificatMembreVerifie, confiance: ConfianceLocale) {
        val membre = auteur.membre
        val zone = confiance.zone(m.zoneDestination)
        val permis: Boolean
        val destinataire: Boolean
        when {
            m.zoneOrigine != m.zoneDestination -> {
                permis = membre.type == TypeMembre.CONTROLEUR
                destinataire = zone.estControleur(adresseAvecOrigine(m.vers))
            }
            membre.type == TypeMembre.TELEPHONE -> {
                permis = membre.cleOrdres
                destinataire = if (auteur.ou == LectureStricteProtocole.PRINCIPAL) {
                    zone.estControleur(adresseAvecOrigine(m.vers), m.organisation)
                } else {
                    val ou = auteur.ou
                    ou != null && IdentifiantsZone.separerNumero(m.vers.machine).first == IdentifiantsZone.separerNumero(ou).first
                }
            }
            else -> {
                permis = membre.type == TypeMembre.CONTROLEUR || membre.type == TypeMembre.SOUSCONTROLEUR
                destinataire = true
            }
        }
        if (!permis) {
            LectureStricteProtocole.refus("cet auteur ne peut pas donner cet ordre", "signataire_refuse")
        }
        if (!destinataire) {
            LectureStricteProtocole.refus("un ordre va seulement au contrôleur concerné", "pas_controleur")
        }
    }

    private fun verifierDates(m: MessageEnveloppe, maintenant: Instant) {
        val maxEmis = maintenant.plusSeconds(LectureStricteProtocole.TOLERANCE_HORLOGE_S)
        if (!m.expire.isAfter(m.emis) || m.emis.isAfter(maxEmis)) {
            LectureStricteProtocole.refus("dates d'envoi et d'expiration incohérentes", "dates_incoherentes")
        }
        if (m.expire.epochSecond - m.emis.epochSecond > LectureStricteProtocole.DUREE_MAX_S) {
            LectureStricteProtocole.refus("durée de vie de plus de 10 minutes", "duree_excessive")
        }
        if (maintenant.isAfter(m.expire.plusSeconds(LectureStricteProtocole.TOLERANCE_HORLOGE_S))) {
            LectureStricteProtocole.refus("message expiré", "expire")
        }
    }

    private fun verifierSauts(
        b: EnveloppeBrute,
        m: MessageEnveloppe,
        confiance: ConfianceLocale,
        maintenant: Instant,
    ): List<SautEnveloppe> {
        if (b.chemin.isEmpty()) {
            LectureStricteProtocole.refus("chemin vide", "premier_saut_invalide")
        }
        val minHoro = m.emis.minusSeconds(LectureStricteProtocole.TOLERANCE_HORLOGE_S)
        val maxHoro = maintenant.plusSeconds(LectureStricteProtocole.TOLERANCE_HORLOGE_S)
        val sauts = ArrayList<SautEnveloppe>(b.chemin.size)
        var precedente = b.sig
        for ((idx, sb) in b.chemin.withIndex()) {
            val i = idx + 1
            val sObj = LectureStricteProtocole.exigerChampsExacts(
                LectureStricteProtocole.lireObjetJsonStrict(sb.texte, 1024),
                CLES_SAUT,
                "saut $i",
            )
            val passerelleBrute = LectureStricteProtocole.chaine(sObj["passerelle"], 64, "saut $i.passerelle")
            val passerelle = try {
                LectureStricteProtocole.lireCnMembre(passerelleBrute, TypeMembre.RELAIS).cn
            } catch (_: ErreurFederationProtocole) {
                LectureStricteProtocole.refus("saut $i.passerelle : connecteur ou passerelle attendu")
            }
            val organisation = LectureStricteProtocole.identifiant(sObj["organisation"], "saut $i.organisation")
            val suivant = LectureStricteProtocole.nomDeMembre(
                sObj["suivant"],
                TypeMembre.RELAIS + TypeMembre.TELEPHONE,
                "saut $i.suivant",
                numero = true,
            )
            val horodatage = LectureStricteProtocole.dateUtcStrict(sObj["horodatage"], "saut $i.horodatage")

            val inconnue = organisation !in confiance.organisations
            if (!(inconnue && i < b.chemin.size)) {
                val cert = confiance.verifierCertificat(sb.certPem, organisation, maintenant)
                if (cert.cn != passerelle) {
                    LectureStricteProtocole.refus("un saut est signé par un autre membre", "chemin_incoherent")
                }
                ConfianceLocale.verifierSignatureEcdsa(cert.clePublique, sb.sig, octetsSaut(b.corps, precedente, sb.texte))
            }
            if (horodatage.isBefore(minHoro) || horodatage.isAfter(maxHoro)) {
                LectureStricteProtocole.refus("heure de passage incohérente", "dates_incoherentes")
            }
            sauts += SautEnveloppe(passerelle, organisation, suivant, horodatage)
            precedente = sb.sig
        }
        return sauts
    }

    private fun verifierPremierSaut(
        premier: SautEnveloppe,
        m: MessageEnveloppe,
        auteur: CertificatMembreVerifie?,
        confiance: ConfianceLocale,
    ) {
        val parPasserelle = premier.passerelle.startsWith("passerelle-")
        if (auteur != null && parPasserelle != (auteur.membre.type == TypeMembre.TELEPHONE)) {
            LectureStricteProtocole.refus("le premier saut ne convient pas à ce type d'auteur", "premier_saut_invalide")
        }
        if (parPasserelle) {
            if (premier.organisation != m.organisation) {
                LectureStricteProtocole.refus("passerelle d'une autre organisation que l'auteur", "premier_saut_invalide")
            }
            return
        }
        if (premier.passerelle != "connecteur-${m.zoneOrigine}") {
            LectureStricteProtocole.refus("le premier saut n'est pas le connecteur de ${m.zoneOrigine}", "premier_saut_invalide")
        }
        if (m.zoneOrigine in confiance.zones) {
            confiance.exigerGestion(premier.organisation, m.zoneOrigine)
        }
    }

    private fun verifierForme(sauts: List<SautEnveloppe>, moi: String, deposant: String?) {
        if (sauts.drop(1).any { !it.passerelle.startsWith("passerelle-") }) {
            LectureStricteProtocole.refus("seule une passerelle peut relayer", "chemin_incoherent")
        }
        val noms = sauts.map { it.nom }
        if (noms.toSet().size != noms.size || moi in noms) {
            LectureStricteProtocole.refus("le message est déjà passé par ici", "boucle")
        }
        for (k in 0 until sauts.size - 1) {
            if (sauts[k].suivant != sauts[k + 1].nom) {
                LectureStricteProtocole.refus("les sauts ne se suivent pas", "chemin_incoherent")
            }
        }
        if (sauts.last().suivant != moi) {
            LectureStricteProtocole.refus("ce message est destiné à un autre membre", "mauvais_destinataire")
        }
        if (deposant.isNullOrBlank()) {
            LectureStricteProtocole.refus("déposant TLS absent", "deposant_incoherent")
        }
        if (sauts.last().nom != deposant) {
            LectureStricteProtocole.refus("déposé par un autre membre que le dernier saut", "deposant_incoherent")
        }
    }

    internal fun certPem(cert: X509Certificate): String {
        val b64 = Base64.getMimeEncoder(64, "\n".toByteArray()).encodeToString(cert.encoded)
        return "-----BEGIN CERTIFICATE-----\n$b64\n-----END CERTIFICATE-----\n"
    }

    private fun readCn(cert: X509Certificate): String? {
        val rdns = org.bouncycastle.asn1.x500.X500Name.getInstance(cert.subjectX500Principal.encoded)
            .getRDNs(org.bouncycastle.asn1.x500.style.BCStyle.CN)
        return rdns.firstOrNull()?.first?.value?.toString()
    }
}
