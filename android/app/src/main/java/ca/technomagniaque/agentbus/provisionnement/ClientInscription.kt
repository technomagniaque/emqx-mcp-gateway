package ca.technomagniaque.agentbus.provisionnement

import ca.technomagniaque.agentbus.bus.Addressing
import ca.technomagniaque.agentbus.bus.CanonicalJson
import ca.technomagniaque.agentbus.crypto.CertificateChainValidator
import ca.technomagniaque.agentbus.crypto.KeyAliases
import ca.technomagniaque.agentbus.crypto.NiveauMaterielCle
import ca.technomagniaque.agentbus.federation.AccesPasserelle
import ca.technomagniaque.agentbus.federation.CheminLien
import ca.technomagniaque.agentbus.federation.ConfianceAppareil
import ca.technomagniaque.agentbus.federation.ConfianceLocale
import ca.technomagniaque.agentbus.federation.ErreurFederationProtocole
import ca.technomagniaque.agentbus.federation.IdentifiantsZone
import ca.technomagniaque.agentbus.federation.MaZone
import ca.technomagniaque.agentbus.federation.MaZoneStore
import ca.technomagniaque.agentbus.federation.NiveauCriticite
import ca.technomagniaque.agentbus.federation.RattachementGroupe
import ca.technomagniaque.agentbus.federation.TypeClientZone
import ca.technomagniaque.agentbus.federation.TypeControleur
import ca.technomagniaque.agentbus.federation.ZoneDejaJointeException
import ca.technomagniaque.agentbus.federation.ZoneIllisibleException
import ca.technomagniaque.agentbus.tls.ClientIdentity
import java.io.IOException
import java.math.BigInteger
import java.security.MessageDigest
import java.security.Provider
import java.security.SecureRandom
import java.security.cert.X509Certificate
import java.time.Clock
import java.time.Duration
import java.time.Instant
import java.util.Base64
import java.util.Date

/** Demande d'inscription préparée une seule fois en mémoire (A37 : jamais persistée sur disque). */
data class DemandeInscriptionPreparee(
    val aliasTls: String,
    val aliasOrdres: String,
    val niveaux: Map<String, NiveauMaterielCle>,
    val reqBytes: ByteArray,
)

/** Résumé prouvé par le serveur à l'étape 1 (`/v1/invitation/ouvrir`), avant toute création de clé ou écriture. */
data class InvitationOuverte(
    val lien: LienInvitation,
    val id: String,
    val defi: ByteArray,
    val expire: Instant,
    val identifiantMachine: String,
    val cnTls: String,
    val cnOrdres: String,
    val zoneId: String,
    val nomZone: String,
    val organisationId: String,
    val nomOrganisation: String,
    val criticite: NiveauCriticite,
    val controleurAdresse: String,
    val acces: List<AccesPasserelle>,
    val attestations: List<String>,
    val roles: List<String>,
    val caPem: String,
    val caCert: X509Certificate,
    val caSha256: String,
    val confianceJson: String = "",
    val confiance: ConfianceLocale? = null,
    val controleurGroupe: String? = null,
) {
    /** Conservée uniquement en mémoire vive tant que l'issue réseau est incertaine (A37). */
    @Transient
    internal var demandeEnAttente: DemandeInscriptionPreparee? = null
}

sealed class ResultatOuverture {
    data class Pret(val ouverte: InvitationOuverte) : ResultatOuverture()
    data class Refus(val erreur: ExplicationErreurInscription, val detailTechnique: String) : ResultatOuverture()
}

sealed class ResultatInscriptionReseau {
    data class Inscrit(
        val zone: MaZone,
        val niveauxMateriels: Map<String, NiveauMaterielCle>,
        val expirationCertificats: Instant,
    ) : ResultatInscriptionReseau()

    data class Refus(val erreur: ExplicationErreurInscription, val detailTechnique: String) : ResultatInscriptionReseau()
}

sealed class ResultatRenouvellement {
    data class AJour(val expire: Instant, val renouvele: Boolean) : ResultatRenouvellement()
    data class Suspendu(val erreur: ExplicationErreurInscription) : ResultatRenouvellement()
    data class Refus(
        val erreur: ExplicationErreurInscription,
        val detailTechnique: String,
        val estDefinitif: Boolean = false,
    ) : ResultatRenouvellement()
}

/**
 * Client complet du protocole d'inscription § 7 (`ouvrir`, `inscrire`, `renouveler`).
 *
 * - Étape 1 (`ouvrir`) vérifie strictement dans cet ordre : preuve HMAC du serveur -> nonce unique ->
 *   empreinte `a` (si fournie) -> validité de l'AC ET émission par elle du certificat TLS observé sur
 *   la connexion -> champs A23/A24 sans aucune valeur par défaut ; aucune clé ni écriture locale.
 * - Étape 2 (`inscrire`) régénère toute clé sans certificat accepté avec le défi reçu (A27), envoie
 *   l'attestation (interface extensible `FournisseurAttestationAppareil`) uniquement si son genre est
 *   dans `attestations` (et pour `ordres` sans CSR), réessaie à l'octet près en cas de réponse perdue,
 *   valide les deux certificats + `OU` + `CN`, puis persiste `MaZone`.
 * - Étape 3 (`renouveler`) est silencieux en mTLS sous les 45 jours avant expiration, sans CSR ni
 *   biométrie ; `identifiant_suspendu` conserve toutes les clés et réglages sans rien effacer.
 */
class ClientInscription(
    private val transport: TransportHttpsInscription,
    private val fournisseurClesParMachine: (String) -> FournisseurClesInscription,
    private val fournisseurAttestationParMachine: (String) -> FournisseurAttestationAppareil?,
    private val planificateur: PlanificateurRenouvellement,
    private val clock: Clock = Clock.systemUTC(),
    private val rng: SecureRandom = SecureRandom(),
    private val alternateSigner: Provider? = null,
) {
    companion object {
        const val ROUTE_OUVRIR = "/v1/invitation/ouvrir"
        const val ROUTE_INSCRIRE = "/v1/invitation/inscrire"
        const val ROUTE_RENOUVELER = "/v1/renouveler"
        const val MAX_OUVRIR_OCTETS = 64 * 1024
        const val MAX_INSCRIRE_OCTETS = 256 * 1024
        val FENETRE_RENOUVELLEMENT: Duration = Duration.ofDays(45)
        private val CLES_OUVRIR_ENVELOPPE = setOf("corps", "preuve")
        private val CLES_OUVRIR_CORPS = setOf(
            "id", "nonce", "defi", "expire", "type", "machine", "ca_pem",
            "zone", "nom_zone", "organisation", "nom_organisation", "criticite",
            "controleur", "controleur_groupe", "acces", "attestations", "roles", "confiance", "sceau",
        )
        private val CLES_ACCES = setOf("hote", "port", "chemin", "priorite")
        private val CLES_INSCRIRE_REPONSE = setOf("machine", "ca_pem", "certificats", "expire")
        private val CLES_ERREUR = setOf("erreur", "message")
        private val CODES_ERREUR_INSCRIPTION_DEFINITIFS = setOf(
            "invitation_inconnue",
            "preuve_invalide",
            "attestation_refusee",
            "cle_refusee",
            "appareil_revoque",
            "requete_invalide",
            "aucun_identifiant_libre",
            "demande_refusee",
            "attestation_non_prise_en_charge",
        )
    }

    fun ouvrir(lien: LienInvitation): ResultatOuverture {
        val now = clock.instant()
        val nowDate = Date.from(now)
        val cle = lien.deriverCle()
        try {
            val nonceEnvoyee = ByteArray(32).also { rng.nextBytes(it) }
            val nonceB64 = Base64.getEncoder().encodeToString(nonceEnvoyee)
            val reqJson = CanonicalJson.compact(
                linkedMapOf("v" to 2, "id" to lien.identifiant, "nonce" to nonceB64)
            ).toByteArray(Charsets.UTF_8)

            val rep = try {
                transport.postOuverture(lien.serveurUrl, ROUTE_OUVRIR, reqJson, MAX_OUVRIR_OCTETS)
            } catch (e: SecuriteTlsException) {
                val code = if (e.protocoleInsuffisant) "tls_refuse" else "ac_invalide"
                return ResultatOuverture.Refus(ErreursInscription.expliquer(code), e.message ?: "")
            } catch (e: ReponseTropLongueException) {
                return ResultatOuverture.Refus(ErreursInscription.expliquer("reponse_trop_longue"), e.message ?: "")
            } catch (e: ServeurLentException) {
                return ResultatOuverture.Refus(ErreursInscription.expliquer("delai_depasse"), e.message ?: "")
            } catch (e: Exception) {
                return ResultatOuverture.Refus(ErreursInscription.expliquer("reseau_indisponible"), e.message ?: "")
            }

            if (rep.statutHttp != 200) {
                val (code, msg) = lireErreurServeur(rep.corpsOctets)
                return ResultatOuverture.Refus(ErreursInscription.expliquer(code, msg), msg)
            }

            val env = try {
                CanonicalJson.parseStrictObject(String(rep.corpsOctets, Charsets.UTF_8), MAX_OUVRIR_OCTETS)
            } catch (e: Exception) {
                return ResultatOuverture.Refus(ErreursInscription.expliquer("requete_invalide"), "réponse JSON illisible : ${e.message}")
            }
            if (env.keys != CLES_OUVRIR_ENVELOPPE) {
                return ResultatOuverture.Refus(ErreursInscription.expliquer("requete_invalide"), "enveloppe ouvrir invalide")
            }
            val corpsBrut = env["corps"] as? String
                ?: return ResultatOuverture.Refus(ErreursInscription.expliquer("requete_invalide"), "corps absent")
            val preuveB64 = env["preuve"] as? String
                ?: return ResultatOuverture.Refus(ErreursInscription.expliquer("requete_invalide"), "preuve absente")
            val preuveRecue = try {
                Base64.getDecoder().decode(preuveB64)
            } catch (e: Exception) {
                return ResultatOuverture.Refus(ErreursInscription.expliquer("serveur_non_prouve"), "preuve base64 invalide")
            }

            // 1) Preuve HMAC du serveur AVANT d'accorder foi au contenu du corps.
            val preuveAttendue = InvitationCrypto.preuveServeur(cle, corpsBrut)
            if (!InvitationCrypto.preuveValide(preuveAttendue, preuveRecue)) {
                return ResultatOuverture.Refus(
                    ErreursInscription.expliquer("serveur_non_prouve"),
                    "HMAC serveur invalide pour l'invitation ${lien.identifiant}",
                )
            }

            val corps = try {
                CanonicalJson.parseStrictObject(corpsBrut, MAX_OUVRIR_OCTETS)
            } catch (e: Exception) {
                return ResultatOuverture.Refus(ErreursInscription.expliquer("requete_invalide"), "corps ouvrir illisible : ${e.message}")
            }
            if (!corps.keys.containsAll(CLES_OUVRIR_CORPS) || (corps.keys - CLES_OUVRIR_CORPS).isNotEmpty()) {
                val manquants = CLES_OUVRIR_CORPS - corps.keys
                val codeForme = if ("confiance" in manquants || "sceau" in manquants || "controleur_groupe" in manquants) {
                    "champ_invalide"
                } else {
                    "requete_invalide"
                }
                return ResultatOuverture.Refus(
                    ErreursInscription.expliquer(codeForme),
                    "champs exacts attendus dans ouvrir (manquants : $manquants)",
                )
            }

            // 2) Vérifier l'id et le nonce aléatoire unique.
            val idRecu = reqStr(corps, "id")
            if (idRecu != lien.identifiant) {
                return ResultatOuverture.Refus(ErreursInscription.expliquer("nonce_invalide"), "id inattendu '$idRecu'")
            }
            val nonceRecu = Base64.getDecoder().decode(reqStr(corps, "nonce"))
            if (!MessageDigest.isEqual(nonceRecu, nonceEnvoyee)) {
                return ResultatOuverture.Refus(ErreursInscription.expliquer("nonce_invalide"), "nonce non concordant")
            }

            // 3) Défi, expiration, et AC reçue : contrôle de l'empreinte `a` (si présente) et de la signature du cert TLS.
            val defi = Base64.getDecoder().decode(reqStr(corps, "defi"))
            require(defi.size == 32) { "défi de 32 octets attendu" }
            val expire = Instant.parse(reqStr(corps, "expire"))
            if (!now.isBefore(expire)) {
                return ResultatOuverture.Refus(ErreursInscription.expliquer("invitation_inconnue"), "invitation expirée ($expire)")
            }

            val caPem = corps["ca_pem"] as? String ?: throw IllegalArgumentException("ca_pem absent")
            val caCert = CertificateChainValidator.parsePem(caPem.toByteArray(Charsets.US_ASCII))
            CertificateChainValidator.controlerAc(caCert, nowDate)
            val caSha256 = CertificateChainValidator.sha256Certificat(caCert)
            if (lien.empreinteAc != null && !CertificateChainValidator.empreinteCorrespond(caCert, lien.empreinteAc)) {
                return ResultatOuverture.Refus(
                    ErreursInscription.expliquer("ac_invalide"),
                    "empreinte AC reçue ($caSha256) ≠ lien (${lien.empreinteAc})",
                )
            }
            val hoteConnexion = java.net.URI(lien.serveurUrl).host.removePrefix("[").removeSuffix("]")
            try {
                CertificateChainValidator.verifierServeurTlsParAc(rep.certificatServeurTls, caCert, hoteConnexion, nowDate)
            } catch (e: Exception) {
                return ResultatOuverture.Refus(ErreursInscription.expliquer("ac_invalide"), e.message ?: "TLS non émis par l'AC")
            }

            // 3b) Confiance scellée v2 (K2 + organisation + controleur_groupe + confiance) avant toute création de clé (§ 7).
            val cleTemoin = lien.deriverCleTemoin()
            val verifOuverture = try {
                ConfianceAppareil.verifierOuverture(corpsBrut, cleTemoin)
            } catch (e: ErreurFederationProtocole) {
                return ResultatOuverture.Refus(ErreursInscription.expliquer(e.code, e.message), e.message)
            } finally {
                cleTemoin.fill(0)
            }

            // 4) Champs A23 (aucune valeur par défaut) & A24 (séparation machine / CN, .r<n>).
            val type = reqStr(corps, "type")
            require(type == "telephone") { "type d'invitation non pris en charge sur téléphone : '$type'" }
            val machine = IdentifiantsZone.validerNomMachine(reqStr(corps, "machine"))
            val zoneId = IdentifiantsZone.validerSlug(reqStr(corps, "zone"), "zone")
            val nomZone = reqStr(corps, "nom_zone")
            val organisationId = IdentifiantsZone.validerSlug(reqStr(corps, "organisation"), "organisation")
            val nomOrganisation = reqStr(corps, "nom_organisation")
            val criticite = NiveauCriticite.depuisProtocole(reqStr(corps, "criticite"))
            val controleurBrut = reqStr(corps, "controleur")
            val controleurAddr = Addressing.parseAddress(controleurBrut)
            require(controleurAddr.kind != Addressing.WILDCARD && controleurAddr.host != Addressing.WILDCARD) {
                "adresse de contrôleur trop large : '$controleurBrut'"
            }
            val accesRaw = corps["acces"] as? List<*> ?: throw IllegalArgumentException("liste acces attendue")
            require(accesRaw.isNotEmpty()) { "aucun point d'accès passerelle fourni" }
            val acces = accesRaw.map { item ->
                val m = item as? Map<*, *> ?: throw IllegalArgumentException("entrée acces invalide")
                require(m.keys == CLES_ACCES) { "champs d'accès invalides : ${m.keys}" }
                AccesPasserelle(
                    host = reqStr(m, "hote"),
                    port = (m["port"] as? BigInteger)?.intValueExact()
                        ?: throw IllegalArgumentException("port passerelle entier attendu"),
                    chemin = CheminLien.valueOf(reqStr(m, "chemin")),
                    priorite = (m["priorite"] as? BigInteger)?.intValueExact()
                        ?: throw IllegalArgumentException("priorite passerelle entière attendue"),
                )
            }
            val attestations = (corps["attestations"] as? List<*>)
                ?.map { it as? String ?: throw IllegalArgumentException("attestation textuelle attendue") }
                ?: throw IllegalArgumentException("liste attestations attendue")
            val roles = (corps["roles"] as? List<*>)
                ?.map { it as? String ?: throw IllegalArgumentException("rôle textuel attendu") }
                ?: throw IllegalArgumentException("liste roles attendue")
            require(roles == listOf("tls", "ordres")) { "rôles inattendus pour un téléphone : $roles" }

            return ResultatOuverture.Pret(
                InvitationOuverte(
                    lien = lien,
                    id = idRecu,
                    defi = defi,
                    expire = expire,
                    identifiantMachine = machine,
                    cnTls = KeyAliases.cnTls(machine),
                    cnOrdres = KeyAliases.cnOrdres(machine),
                    zoneId = zoneId,
                    nomZone = nomZone,
                    organisationId = organisationId,
                    nomOrganisation = nomOrganisation,
                    criticite = criticite,
                    controleurAdresse = controleurBrut,
                    acces = acces,
                    attestations = attestations,
                    roles = roles,
                    caPem = caPem,
                    caCert = caCert,
                    caSha256 = caSha256,
                    confianceJson = verifOuverture.confianceJson,
                    confiance = verifOuverture.confiance,
                    controleurGroupe = verifOuverture.controleurGroupe,
                )
            )
        } catch (e: ErreurFederationProtocole) {
            return ResultatOuverture.Refus(ErreursInscription.expliquer(e.code, e.message), e.message)
        } catch (e: Exception) {
            return ResultatOuverture.Refus(
                ErreursInscription.expliquer("requete_invalide", e.message),
                e.message ?: e::class.java.simpleName,
            )
        } finally {
            cle.fill(0)
        }
    }

    /**
     * Inscription réelle (étape 2 : `POST /v1/invitation/inscrire`).
     * En cas de réponse perdue ([ReponsePerdueException] / timeout), renvoie la **même** demande
     * JSON signée octet pour octet jusqu'à [maxEssaisPerte] tentatives.
     */
    fun inscrire(
        ouverte: InvitationOuverte,
        nomAppareil: String,
        verifierAvantEcriture: () -> Unit,
        enregistrerZone: (MaZone) -> Unit,
        maxEssaisPerte: Int = 2,
    ): ResultatInscriptionReseau {
        val now = clock.instant()
        if (!now.isBefore(ouverte.expire)) {
            return ResultatInscriptionReseau.Refus(
                ErreursInscription.expliquer("invitation_inconnue"),
                "invitation expirée (${ouverte.expire})",
            )
        }
        try {
            verifierAvantEcriture()
        } catch (e: ZoneDejaJointeException) {
            return ResultatInscriptionReseau.Refus(
                ErreursInscription.expliquer("demande_refusee", e.message),
                e.message ?: "zone déjà jointe",
            )
        } catch (e: ZoneIllisibleException) {
            return ResultatInscriptionReseau.Refus(
                ErreursInscription.expliquer("requete_invalide", e.message),
                e.message ?: "zone locale illisible",
            )
        }

        val machine = ouverte.identifiantMachine
        val fournisseur = fournisseurClesParMachine(machine)
        val fournisseurAttest = fournisseurAttestationParMachine(machine)

        val existante = ouverte.demandeEnAttente
        val preparee = if (existante != null) {
            existante
        } else {
            val aliasTls = KeyAliases.tlsAlias(machine)
            val aliasOrdres = KeyAliases.ordresAlias(machine, 1)
            val niveaux = try {
                linkedMapOf(
                    aliasTls to fournisseur.assurerCleMaterielle(aliasTls, ouverte.defi),
                    aliasOrdres to fournisseur.assurerCleMaterielle(aliasOrdres, ouverte.defi),
                )
            } catch (e: Exception) {
                return ResultatInscriptionReseau.Refus(
                    ErreursInscription.expliquer("attestation_refusee", e.message),
                    "préparation des clés matérielles : ${e.message}",
                )
            }
            val reqBytes = try {
                construireDemandeInscriptionOctets(
                    ouverte = ouverte,
                    nomAppareil = nomAppareil,
                    fournisseur = fournisseur,
                    fournisseurAttest = fournisseurAttest,
                    aliasTls = aliasTls,
                    aliasOrdres = aliasOrdres,
                )
            } catch (e: Exception) {
                return ResultatInscriptionReseau.Refus(
                    ErreursInscription.expliquer("cle_refusee", e.message),
                    "construction demande inscription : ${e.message}",
                )
            }
            DemandeInscriptionPreparee(aliasTls, aliasOrdres, niveaux, reqBytes).also {
                ouverte.demandeEnAttente = it
            }
        }

        val aliasTls = preparee.aliasTls
        val aliasOrdres = preparee.aliasOrdres
        val niveaux = preparee.niveaux
        val reqBytes = preparee.reqBytes

        var rep: ReponseHttpsBrute? = null
        var derniereErr: Exception? = null
        for (essai in 1..maxEssaisPerte.coerceAtLeast(1)) {
            try {
                rep = transport.postPinne(
                    ouverte.lien.serveurUrl,
                    ROUTE_INSCRIRE,
                    reqBytes,
                    ouverte.caCert,
                    MAX_INSCRIRE_OCTETS,
                )
                break
            } catch (e: ReponsePerdueException) {
                derniereErr = e
            } catch (e: ServeurLentException) {
                derniereErr = e
            } catch (e: SecuriteTlsException) {
                val code = if (e.protocoleInsuffisant) "tls_refuse" else "ac_invalide"
                return ResultatInscriptionReseau.Refus(ErreursInscription.expliquer(code), e.message ?: "")
            } catch (e: ReponseTropLongueException) {
                return ResultatInscriptionReseau.Refus(ErreursInscription.expliquer("reponse_trop_longue"), e.message ?: "")
            } catch (e: Exception) {
                return ResultatInscriptionReseau.Refus(ErreursInscription.expliquer("reseau_indisponible"), e.message ?: "")
            }
        }
        val reponse = rep ?: return ResultatInscriptionReseau.Refus(
            ErreursInscription.expliquer(if (derniereErr is ServeurLentException) "delai_depasse" else "reseau_indisponible"),
            derniereErr?.message ?: "aucune réponse reçue",
        )

        if (reponse.statutHttp != 200) {
            val (code, msg, codeReconnu) = lireErreurServeurDetail(reponse.corpsOctets)
            val exp = ErreursInscription.expliquer(code, msg)
            // A64 : une réponse d'erreur illisible ou non reconnue comme définitive conserve la demande.
            if (codeReconnu && code in CODES_ERREUR_INSCRIPTION_DEFINITIFS && !exp.conserverClesEtReessayer) {
                ouverte.demandeEnAttente = null
            }
            return ResultatInscriptionReseau.Refus(exp, msg)
        }

        return try {
            val obj = CanonicalJson.parseStrictObject(String(reponse.corpsOctets, Charsets.UTF_8), MAX_INSCRIRE_OCTETS)
            require(obj.keys == CLES_INSCRIRE_REPONSE) { "champs inattendus dans la réponse d'inscription : ${obj.keys}" }
            val machineRep = IdentifiantsZone.validerNomMachine(reqStr(obj, "machine"))
            require(machineRep == machine) { "machine reçue '$machineRep' ≠ attendue '$machine'" }

            val caRepPem = obj["ca_pem"] as? String ?: throw IllegalArgumentException("ca_pem absent")
            val caRepCert = CertificateChainValidator.parsePem(caRepPem.toByteArray(Charsets.US_ASCII))
            val confiance = ouverte.confiance
                ?: throw IllegalStateException("confiance scellée absente de l'invitation ouverte")
            val autoritesAppareils = confiance.autoritesAppareilsActives(ouverte.organisationId)
            require(autoritesAppareils.isNotEmpty()) {
                "aucune autorité d'appareils active dans la confiance de la zone"
            }
            val caRepSha256 = CertificateChainValidator.sha256Certificat(caRepCert)
            require(
                CertificateChainValidator.empreinteCorrespond(caRepCert, ouverte.caSha256) ||
                    autoritesAppareils.any { CertificateChainValidator.empreinteCorrespond(it, caRepSha256) }
            ) {
                "AC reçue à l'inscription absente des autorités d'appareils prouvées"
            }

            val certsMap = obj["certificats"] as? Map<*, *> ?: throw IllegalArgumentException("bloc certificats attendu")
            val tlsPemStr = (certsMap["tls"] as? String)
                ?: throw IllegalArgumentException("certificat tls absent")
            val ordresPemStr = (certsMap["ordres"] as? String)
                ?: throw IllegalArgumentException("certificat ordres absent")
            val tlsPem = tlsPemStr.toByteArray(Charsets.US_ASCII)
            val ordresPem = ordresPemStr.toByteArray(Charsets.US_ASCII)

            val nowInstant = clock.instant()
            val nowDate = Date.from(nowInstant)
            val verifTls = ConfianceAppareil.verifierCertificat(
                tlsPemStr, confiance, ouverte.organisationId, ouverte.controleurGroupe, nowInstant,
            )
            require(verifTls.cn == KeyAliases.cnTls(machine)) {
                "CN TLS '${verifTls.cn}' ≠ '${KeyAliases.cnTls(machine)}'"
            }
            val verifOrdres = ConfianceAppareil.verifierCertificat(
                ordresPemStr, confiance, ouverte.organisationId, ouverte.controleurGroupe, nowInstant,
            )
            require(verifOrdres.cn == KeyAliases.cnOrdres(machine)) {
                "CN ordres '${verifOrdres.cn}' ≠ '${KeyAliases.cnOrdres(machine)}'"
            }

            val leafTls = CertificateChainValidator.parsePem(tlsPem)
            val chaineTls = CertificateChainValidator.validateParmiAutorites(
                alias = aliasTls,
                leaf = leafTls,
                autorites = autoritesAppareils,
                keystorePublicKey = fournisseur.clePublique(aliasTls),
                now = nowDate,
                commonName = KeyAliases.cnTls(machine),
                organisationAttendue = null,
            )
            val leafOrdres = CertificateChainValidator.parsePem(ordresPem)
            val chaineOrdres = CertificateChainValidator.validateParmiAutorites(
                alias = aliasOrdres,
                leaf = leafOrdres,
                autorites = autoritesAppareils,
                keystorePublicKey = fournisseur.clePublique(aliasOrdres),
                now = nowDate,
                commonName = KeyAliases.cnOrdres(machine),
                organisationAttendue = null,
            )
            val ouTls = IdentifiantsZone.validerSlug(CertificateChainValidator.lireOuUnique(leafTls), "ou_tls")
            val ouOrdres = IdentifiantsZone.validerSlug(CertificateChainValidator.lireOuUnique(leafOrdres), "ou_ordres")
            require(ouTls == ouOrdres) { "OU incohérente entre tls ('$ouTls') et ordres ('$ouOrdres')" }

            val zone = MaZone(
                zoneId = ouverte.zoneId,
                nomZone = ouverte.nomZone,
                organisationId = ouverte.organisationId,
                nomOrganisation = ouverte.nomOrganisation,
                caPem = caRepPem,
                caSha256 = ouverte.caSha256,
                identiteMachine = machine,
                cnCertificat = KeyAliases.cnTls(machine),
                serveurInscriptionUrl = ouverte.lien.serveurUrl,
                typeClient = TypeClientZone.TELEPHONE,
                groupe = RattachementGroupe(
                    groupeId = ouTls,
                    typeControleur = if (ouverte.controleurGroupe == null) TypeControleur.PRINCIPAL else TypeControleur.SOUS_CONTROLEUR,
                    controleurAdresse = ouverte.controleurGroupe ?: ouverte.controleurAdresse,
                ),
                criticite = ouverte.criticite,
                acces = ouverte.acces,
                aliasCleTls = aliasTls,
                aliasCleOrdres = aliasOrdres,
                inscritLe = now.toString(),
                confianceJson = ouverte.confianceJson,
                controleurGroupe = ouverte.controleurGroupe,
            )

            fournisseur.importerChaine(aliasTls, chaineTls)
            fournisseur.importerChaine(aliasOrdres, chaineOrdres)
            enregistrerZone(zone)
            ouverte.demandeEnAttente = null

            val expMin = minOf(leafTls.notAfter.toInstant(), leafOrdres.notAfter.toInstant())
            planificateur.planifier(aliasTls, expMin.minus(FENETRE_RENOUVELLEMENT))
            ResultatInscriptionReseau.Inscrit(zone, niveaux, expMin)
        } catch (e: ErreurFederationProtocole) {
            ResultatInscriptionReseau.Refus(ErreursInscription.expliquer(e.code, e.message), e.message)
        } catch (e: Exception) {
            ResultatInscriptionReseau.Refus(
                ErreursInscription.expliquer("requete_invalide", e.message),
                e.message ?: e::class.java.simpleName,
            )
        }
    }

    /**
     * Construction unique de la requête JSON `/v1/invitation/inscrire` (`corps`, `preuve`, `temoin`,
     * témoin de l'inscription, contrat § 7).
     */
    internal fun construireDemandeInscriptionOctets(
        ouverte: InvitationOuverte,
        nomAppareil: String,
        fournisseur: FournisseurClesInscription,
        fournisseurAttest: FournisseurAttestationAppareil?,
        aliasTls: String,
        aliasOrdres: String,
    ): ByteArray {
        val libelleAppareil = nomAppareil.trim().ifEmpty { "Android" }.take(80)
        val envoyerAttest = fournisseurAttest != null && fournisseurAttest.genre in ouverte.attestations
        val clesList = listOf(
            linkedMapOf<String, Any?>("role" to "tls", "csr_pem" to fournisseur.construireCsrPem(aliasTls)).apply {
                if (envoyerAttest) put("attestation", fournisseurAttest!!.preparerAttestation(aliasTls).toJsonMap())
            },
            linkedMapOf<String, Any?>("role" to "ordres").apply {
                if (envoyerAttest) put("attestation", fournisseurAttest!!.preparerAttestation(aliasOrdres).toJsonMap())
            },
        )
        val corpsObj = linkedMapOf<String, Any?>(
            "id" to ouverte.id,
            "defi" to Base64.getEncoder().encodeToString(ouverte.defi),
            "appareil" to linkedMapOf("nom" to libelleAppareil),
            "cles" to clesList,
        )
        val corpsStr = CanonicalJson.compact(corpsObj)
        val cle = ouverte.lien.deriverCle()
        val cleTemoin = ouverte.lien.deriverCleTemoin()
        val (preuveB64, temoinB64) = try {
            Base64.getEncoder().encodeToString(InvitationCrypto.preuveAppareil(cle, corpsStr)) to
                Base64.getEncoder().encodeToString(InvitationCrypto.temoinInscription(cleTemoin, corpsStr))
        } finally {
            cle.fill(0)
            cleTemoin.fill(0)
        }
        return CanonicalJson.compact(
            linkedMapOf("corps" to corpsStr, "preuve" to preuveB64, "temoin" to temoinB64)
        ).toByteArray(Charsets.UTF_8)
    }

    /**
     * Renouvellement silencieux mTLS (`POST /v1/renouveler`) sous les 45 jours avant expiration,
     * avec les mêmes clés publiques (aucune CSR ni empreinte).
     * Sur `identifiant_suspendu`, conserve les clés, les certificats et la zone et replanifie plus tard.
     */
    fun renouvelerSiNecessaire(
        zone: MaZone,
        identiteTls: ClientIdentity?,
        confianceActive: ConfianceLocale? = null,
    ): ResultatRenouvellement {
        val now = clock.instant()
        val fournisseur = fournisseurClesParMachine(zone.identiteMachine)
        if (!fournisseur.existe(zone.aliasCleTls) || !fournisseur.existe(zone.aliasCleOrdres) || identiteTls == null) {
            return ResultatRenouvellement.Refus(
                ErreursInscription.expliquer("cle_refusee", "clé matérielle absente du Keystore"),
                "clé matérielle absente",
                estDefinitif = true,
            )
        }
        val certTls = fournisseur.certificatActuel(zone.aliasCleTls)
            ?: return ResultatRenouvellement.Refus(
                ErreursInscription.expliquer("cle_refusee"),
                "certificat TLS absent",
                estDefinitif = true,
            )
        val certOrdres = fournisseur.certificatActuel(zone.aliasCleOrdres)
            ?: return ResultatRenouvellement.Refus(
                ErreursInscription.expliquer("cle_refusee"),
                "certificat ordres absent",
                estDefinitif = true,
            )

        val expActuelle = minOf(certTls.notAfter.toInstant(), certOrdres.notAfter.toInstant())
        if (!now.isBefore(expActuelle)) {
            return ResultatRenouvellement.Refus(
                ErreursInscription.expliquer("certificat_expire"),
                "certificats déjà expirés ($expActuelle)",
                estDefinitif = true,
            )
        }
        val declencherDes = expActuelle.minus(FENETRE_RENOUVELLEMENT)
        if (now.isBefore(declencherDes)) {
            planificateur.planifier(zone.aliasCleTls, declencherDes)
            return ResultatRenouvellement.AJour(expActuelle, renouvele = false)
        }

        val confiance = confianceActive ?: runCatching { zone.confianceLocale() }.getOrNull()
            ?: return ResultatRenouvellement.Refus(
                ErreursInscription.expliquer("ac_invalide", "confiance locale illisible"),
                "confiance locale illisible",
            )
        val autoritesConnues = zone.autoritesAppareils(confiance)
        if (autoritesConnues.isEmpty()) {
            return ResultatRenouvellement.Refus(
                ErreursInscription.expliquer("ac_invalide", "aucune autorité d'appareils active"),
                "aucune autorité d'appareils active",
            )
        }
        val reqBytes = CanonicalJson.compact(linkedMapOf("roles" to listOf("tls", "ordres"))).toByteArray(Charsets.UTF_8)
        val rep = try {
            transport.postMtlsMultiAc(
                zone.serveurInscriptionUrl,
                ROUTE_RENOUVELER,
                reqBytes,
                autoritesConnues,
                identiteTls,
                alternateSigner,
                MAX_INSCRIRE_OCTETS,
            )
        } catch (e: SecuriteTlsException) {
            val code = if (e.protocoleInsuffisant) "tls_refuse" else "ac_invalide"
            return ResultatRenouvellement.Refus(ErreursInscription.expliquer(code), e.message ?: "")
        } catch (e: ReponseTropLongueException) {
            return ResultatRenouvellement.Refus(ErreursInscription.expliquer("reponse_trop_longue"), e.message ?: "")
        } catch (e: ServeurLentException) {
            return ResultatRenouvellement.Refus(ErreursInscription.expliquer("delai_depasse"), e.message ?: "")
        } catch (e: Exception) {
            return ResultatRenouvellement.Refus(ErreursInscription.expliquer("reseau_indisponible"), e.message ?: "")
        }

        if (rep.statutHttp != 200) {
            val (code, msg) = lireErreurServeur(rep.corpsOctets)
            val explication = ErreursInscription.expliquer(code, msg)
            return if (code == "identifiant_suspendu") {
                planificateur.planifier(zone.aliasCleTls, now.plus(Duration.ofHours(1)))
                ResultatRenouvellement.Suspendu(explication)
            } else {
                ResultatRenouvellement.Refus(explication, msg, estDefinitif = (code == "appareil_revoque"))
            }
        }

        return try {
            val obj = CanonicalJson.parseStrictObject(String(rep.corpsOctets, Charsets.UTF_8), MAX_INSCRIRE_OCTETS)
            require(obj.keys == CLES_INSCRIRE_REPONSE) { "réponse renouveler invalide" }
            val machineRep = IdentifiantsZone.validerNomMachine(reqStr(obj, "machine"))
            require(machineRep == zone.identiteMachine) { "machine changée lors du renouvellement" }
            val nowInstant = clock.instant()
            val nowDate = Date.from(nowInstant)
            val autoritesAppareils = zone.autoritesAppareils(confiance)
            if (autoritesAppareils.isEmpty()) {
                throw ErreurFederationProtocole("autorite_non_permise", "aucune autorité d'appareils active")
            }
            val caRep = CertificateChainValidator.parsePem((obj["ca_pem"] as? String).orEmpty().toByteArray(Charsets.US_ASCII))
            CertificateChainValidator.controlerAc(caRep, nowDate)
            val caRepSha256 = CertificateChainValidator.sha256Certificat(caRep)
            if (autoritesAppareils.none { CertificateChainValidator.empreinteCorrespond(it, caRepSha256) }) {
                throw ErreurFederationProtocole(
                    "autorite_non_permise",
                    "AC reçue au renouvellement absente des autorités d'appareils de la confiance",
                )
            }

            val certs = obj["certificats"] as? Map<*, *> ?: throw IllegalArgumentException("certificats manquants")
            val tlsPemStr = (certs["tls"] as? String).orEmpty()
            val ordresPemStr = (certs["ordres"] as? String).orEmpty()
            val verifTls = ConfianceAppareil.verifierCertificat(
                tlsPemStr, confiance, zone.organisationId, zone.controleurGroupe, nowInstant,
            )
            require(verifTls.cn == zone.cnCertificat) {
                "CN TLS renouvelé '${verifTls.cn}' ≠ '${zone.cnCertificat}'"
            }
            val verifOrdres = ConfianceAppareil.verifierCertificat(
                ordresPemStr, confiance, zone.organisationId, zone.controleurGroupe, nowInstant,
            )
            require(verifOrdres.cn == KeyAliases.cnOrdres(zone.identiteMachine)) {
                "CN ordres renouvelé '${verifOrdres.cn}' ≠ '${KeyAliases.cnOrdres(zone.identiteMachine)}'"
            }
            val leafTls = CertificateChainValidator.parsePem(tlsPemStr.toByteArray(Charsets.US_ASCII))
            val chaineTls = CertificateChainValidator.validateParmiAutorites(
                zone.aliasCleTls, leafTls, autoritesAppareils, fournisseur.clePublique(zone.aliasCleTls),
                now = nowDate, commonName = zone.cnCertificat,
            )
            val leafOrdres = CertificateChainValidator.parsePem(ordresPemStr.toByteArray(Charsets.US_ASCII))
            val chaineOrdres = CertificateChainValidator.validateParmiAutorites(
                zone.aliasCleOrdres, leafOrdres, autoritesAppareils, fournisseur.clePublique(zone.aliasCleOrdres),
                now = nowDate, commonName = KeyAliases.cnOrdres(zone.identiteMachine),
            )
            fournisseur.importerChaine(zone.aliasCleTls, chaineTls)
            fournisseur.importerChaine(zone.aliasCleOrdres, chaineOrdres)
            val nouvExp = minOf(leafTls.notAfter.toInstant(), leafOrdres.notAfter.toInstant())
            planificateur.planifier(zone.aliasCleTls, nouvExp.minus(FENETRE_RENOUVELLEMENT))
            ResultatRenouvellement.AJour(nouvExp, renouvele = true)
        } catch (e: ErreurFederationProtocole) {
            ResultatRenouvellement.Refus(ErreursInscription.expliquer(e.code, e.message), e.message)
        } catch (e: Exception) {
            ResultatRenouvellement.Refus(ErreursInscription.expliquer("requete_invalide", e.message), e.message ?: "")
        }
    }

    private fun lireErreurServeurDetail(octets: ByteArray): Triple<String, String, Boolean> = try {
        val obj = CanonicalJson.parseStrictObject(String(octets, Charsets.UTF_8), MAX_OUVRIR_OCTETS)
        if (!obj.keys.containsAll(CLES_ERREUR)) Triple("requete_invalide", "réponse d'erreur incomplète", false)
        else Triple(reqStr(obj, "erreur"), reqStr(obj, "message"), true)
    } catch (_: Exception) {
        Triple("requete_invalide", "réponse d'erreur illisible", false)
    }

    private fun lireErreurServeur(octets: ByteArray): Pair<String, String> {
        val (code, msg, _) = lireErreurServeurDetail(octets)
        return code to msg
    }

    private fun reqStr(m: Map<*, *>, key: String): String =
        (m[key] as? String)?.trim()?.takeIf { it.isNotEmpty() }
            ?: throw IllegalArgumentException("champ '$key' manquant ou vide")
}
