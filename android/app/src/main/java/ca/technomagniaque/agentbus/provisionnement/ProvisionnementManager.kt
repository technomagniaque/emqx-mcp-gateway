package ca.technomagniaque.agentbus.provisionnement

import ca.technomagniaque.agentbus.crypto.CertificateChainValidator
import ca.technomagniaque.agentbus.crypto.KeyAliases
import ca.technomagniaque.agentbus.crypto.NiveauMaterielCle
import java.security.PublicKey
import java.security.cert.X509Certificate
import java.time.Clock
import java.time.Duration
import java.time.Instant
import java.util.Date

/** Accès abstrait aux clés matérielles et au stockage des chaînes (testable JVM sans Android Keystore). */
interface FournisseurClesInscription {
    val identiteMachine: String
    fun existe(alias: String): Boolean
    fun estInvalidee(alias: String): Boolean
    fun aliasOrdresCourant(): String
    fun prochaineGenerationOrdres(): String
    fun assurerCleMaterielle(alias: String, defi: ByteArray): NiveauMaterielCle
    fun niveauMateriel(alias: String): NiveauMaterielCle?
    fun construireCsrPem(alias: String): String
    fun chaineAttestationPem(alias: String): String
    fun clePublique(alias: String): PublicKey
    fun certificatActuel(alias: String): X509Certificate?
    fun estCertifiee(alias: String, ca: X509Certificate): Boolean
    fun importerChaine(alias: String, chaine: Array<X509Certificate>)
}

enum class PhaseProvisionnement {
    NON_INSCRIT,
    INSCRIT,
    REINSCRIPTION_REQUISE,
    ERREUR,
}

enum class StatutCle {
    ABSENTE,
    NON_CERTIFIEE,
    VALIDE,
    A_RENOUVELER,
    EXPIRE,
    INVALIDEE,
}

data class EtatCleProvisionnement(
    val alias: String,
    val statut: StatutCle,
    val niveauMateriel: NiveauMaterielCle?,
    val valideJusquAu: Instant? = null,
    val renouvelerDes: Instant? = null,
) {
    val strongBox: Boolean get() = niveauMateriel == NiveauMaterielCle.STRONGBOX
}

data class ProvisionnementState(
    val phase: PhaseProvisionnement = PhaseProvisionnement.NON_INSCRIT,
    val message: String = "non inscrit (inscription réseau disponible au lot 4b)",
    val caEmpreinteEpinglee: String? = null,
    val caPem: String? = null,
    val cles: Map<String, EtatCleProvisionnement> = emptyMap(),
    val derniereErreur: String? = null,
    val horodatage: Instant? = null,
)

/**
 * Orchestration pure du provisionnement automatique sans `adb` :
 * crée les clés matérielles (`<identite>-tls` et `<identite>-ordres`), valide les chaînes
 * reçues contre l'AC épinglée et planifie le renouvellement automatique.
 */
class ProvisionnementManager(
    private val service: ServiceInscription,
    private val cles: FournisseurClesInscription,
    private val planificateur: PlanificateurRenouvellement,
    private val clock: Clock = Clock.systemUTC(),
    private val margeRenouvellement: Duration = MARGE_DEFAUT,
) {
    companion object {
        val MARGE_DEFAUT: Duration = Duration.ofDays(7)
        private const val TAILLE_MIN_DEFI = 16
    }

    private val identite: String get() = cles.identiteMachine
    private val aliasTls: String get() = KeyAliases.tlsAlias(identite)

    fun inscrireAvecQr(qr: QrInscription): ProvisionnementState {
        val now = clock.instant()
        if (qr.isExpired(now)) {
            return erreur("QR d'inscription expiré (${qr.expire})", qr.caSha256, now)
        }
        val defi = when (val r = service.obtenirDefi(qr.code)) {
            is ResultatDefi.Ok -> r.defi
            is ResultatDefi.Refus -> return erreur("défi refusé (${r.codeErreur}) : ${r.message}", qr.caSha256, now)
            is ResultatDefi.ErreurReseau -> return erreur("réseau (défi) : ${r.message}", qr.caSha256, now)
        }
        if (defi.defi.size < TAILLE_MIN_DEFI || !now.isBefore(defi.expire)) {
            return erreur("défi reçu invalide ou expiré", qr.caSha256, now)
        }

        val cibles = try {
            preparerCles(defi.defi)
        } catch (e: Exception) {
            return erreur("préparation des clés : ${e.message}", qr.caSha256, now)
        }

        val demandes = try {
            construireDemandes(cibles)
        } catch (e: Exception) {
            return erreur("préparation CSR/attestation : ${e.message}", qr.caSha256, now)
        }

        val reponse = when (val r = service.inscrire(RequeteInscription(qr.code, defi.defi, demandes))) {
            is ResultatInscription.Ok -> r.reponse
            is ResultatInscription.Refus -> return erreur("inscription refusée (${r.codeErreur}) : ${r.message}", qr.caSha256, now)
            is ResultatInscription.ErreurReseau -> return erreur("réseau (inscription) : ${r.message}", qr.caSha256, now)
        }

        return validerEtImporter(cibles.keys.toList(), reponse, qr.caSha256, now, "inscription terminée")
    }

    fun verifierEtRenouvelerSiNecessaire(caEmpreinteEpinglee: String): ProvisionnementState {
        val now = clock.instant()
        val aliases = listOf(aliasTls, cles.aliasOrdresCourant())
        val erreurs = mutableListOf<String>()
        var reinscriptionRequise = false

        for (alias in aliases) {
            if (!cles.existe(alias) || (KeyAliases.isOrdres(identite, alias) && cles.estInvalidee(alias))) {
                reinscriptionRequise = true
                continue
            }
            val cert = cles.certificatActuel(alias)
            if (cert == null) {
                reinscriptionRequise = true
                continue
            }
            val expire = cert.notAfter.toInstant()
            if (!now.isBefore(expire)) {
                reinscriptionRequise = true
                continue
            }
            val declencherA = expire.minus(margeRenouvellement)
            if (now.isBefore(declencherA)) {
                planificateur.planifier(alias, declencherA)
                continue
            }
            renouvelerCle(alias, cert, caEmpreinteEpinglee, now)?.let { erreurs += it }
        }

        val statuts = collecterEtatsCles(aliases, now)
        return when {
            erreurs.isNotEmpty() -> ProvisionnementState(
                phase = PhaseProvisionnement.ERREUR,
                message = "renouvellement en échec (certificat courant conservé si valide)",
                caEmpreinteEpinglee = caEmpreinteEpinglee,
                cles = statuts,
                derniereErreur = erreurs.joinToString(" ; "),
                horodatage = now,
            )
            reinscriptionRequise -> ProvisionnementState(
                phase = PhaseProvisionnement.REINSCRIPTION_REQUISE,
                message = "nouvelle invitation requise (clé absente, invalidée ou certificat expiré)",
                caEmpreinteEpinglee = caEmpreinteEpinglee,
                cles = statuts,
                horodatage = now,
            )
            else -> ProvisionnementState(
                phase = PhaseProvisionnement.INSCRIT,
                message = "certificats valides et renouvellement planifié",
                caEmpreinteEpinglee = caEmpreinteEpinglee,
                cles = statuts,
                horodatage = now,
            )
        }
    }

    private fun renouvelerCle(
        alias: String,
        actuel: X509Certificate,
        caEmpreinteEpinglee: String,
        now: Instant,
    ): String? {
        val csrPem = try {
            verifierEcdsa(alias)
            cles.construireCsrPem(alias)
        } catch (e: Exception) {
            return "$alias : préparation CSR — ${e.message}"
        }
        val req = RequeteRenouvellement(
            alias = alias,
            cn = KeyAliases.commonName(identite, alias),
            csrPem = csrPem,
            attestationPem = try { cles.chaineAttestationPem(alias) } catch (_: Exception) { null },
            certificatActuelPem = CertificateChainValidator.toPem(listOf(actuel)).toByteArray(Charsets.US_ASCII),
        )
        val reponse = when (val r = service.renouveler(req)) {
            is ResultatInscription.Ok -> r.reponse
            is ResultatInscription.Refus -> return "$alias : renouvellement refusé (${r.codeErreur}) : ${r.message}"
            is ResultatInscription.ErreurReseau -> return "$alias : réseau (renouvellement) : ${r.message}"
        }
        val etat = validerEtImporter(listOf(alias), reponse, caEmpreinteEpinglee, now, "renouvellement effectué")
        return etat.derniereErreur
    }

    private fun preparerCles(defi: ByteArray): Map<String, NiveauMaterielCle> {
        val ordresBase = cles.aliasOrdresCourant()
        val ordresCible = if (cles.existe(ordresBase) && cles.estInvalidee(ordresBase)) {
            cles.prochaineGenerationOrdres()
        } else {
            ordresBase
        }
        val cibles = linkedMapOf<String, NiveauMaterielCle>()
        for (alias in listOf(aliasTls, ordresCible)) {
            val niveau = cles.assurerCleMaterielle(alias, defi)
            val confirme = cles.niveauMateriel(alias)
                ?: throw IllegalStateException("clé $alias non matérielle (niveau logiciel refusé)")
            check(confirme == niveau) { "niveau matériel incohérent pour $alias" }
            verifierEcdsa(alias)
            cibles[alias] = confirme
        }
        return cibles
    }

    private fun verifierEcdsa(alias: String) {
        val pub = cles.clePublique(alias)
        require(pub.algorithm == "EC") { "clé ECDSA requise pour $alias (reçu ${pub.algorithm}, pas de RSA)" }
    }

    private fun construireDemandes(cibles: Map<String, NiveauMaterielCle>): List<DemandeCle> =
        cibles.entries.map { (alias, niveau) ->
            DemandeCle(
                alias = alias,
                cn = KeyAliases.commonName(identite, alias),
                csrPem = cles.construireCsrPem(alias),
                attestationPem = cles.chaineAttestationPem(alias),
                niveauMateriel = niveau,
            )
        }

    private fun validerEtImporter(
        aliases: List<String>,
        reponse: ReponseInscription,
        caEmpreinteEpinglee: String,
        now: Instant,
        messageOk: String,
    ): ProvisionnementState {
        val date = Date.from(now)
        val ca = try {
            CertificateChainValidator.parsePem(reponse.caPem)
        } catch (e: Exception) {
            return erreur("AC illisible : ${e.message}", caEmpreinteEpinglee, now)
        }
        if (!QrInscription.empreinteCorrespond(ca, caEmpreinteEpinglee)) {
            return erreur("l'AC reçue ne correspond pas à l'empreinte SHA-256 épinglée", caEmpreinteEpinglee, now)
        }
        if (ca.basicConstraints < 0) {
            return erreur("le certificat d'AC reçu n'est pas une AC", caEmpreinteEpinglee, now)
        }
        try {
            ca.checkValidity(date)
        } catch (e: Exception) {
            return erreur("AC hors de sa période de validité : ${e.message}", caEmpreinteEpinglee, now)
        }

        val chainesValidees = linkedMapOf<String, Array<X509Certificate>>()
        for (alias in aliases) {
            val leafPem = reponse.certificats[alias]
                ?: return erreur("certificat manquant pour $alias", caEmpreinteEpinglee, now)
            val chain = try {
                val leaf = CertificateChainValidator.parsePem(leafPem)
                CertificateChainValidator.validate(
                    alias = alias,
                    leaf = leaf,
                    ca = ca,
                    keystorePublicKey = cles.clePublique(alias),
                    now = date,
                    commonName = KeyAliases.commonName(identite, alias),
                )
            } catch (e: Exception) {
                return erreur("chaîne invalide pour $alias : ${e.message}", caEmpreinteEpinglee, now)
            }
            chainesValidees[alias] = chain
        }

        for ((alias, chain) in chainesValidees) {
            cles.importerChaine(alias, chain)
            val declencherA = chain[0].notAfter.toInstant().minus(margeRenouvellement)
            planificateur.planifier(alias, declencherA)
        }

        return ProvisionnementState(
            phase = PhaseProvisionnement.INSCRIT,
            message = messageOk,
            caEmpreinteEpinglee = caEmpreinteEpinglee,
            caPem = CertificateChainValidator.toPem(listOf(ca)),
            cles = collecterEtatsCles(aliases, now),
            horodatage = now,
        )
    }

    private fun collecterEtatsCles(aliases: List<String>, now: Instant): Map<String, EtatCleProvisionnement> =
        aliases.associateWith { alias ->
            val niveau = cles.niveauMateriel(alias)
            if (!cles.existe(alias) || niveau == null) {
                EtatCleProvisionnement(alias, StatutCle.ABSENTE, niveauMateriel = null)
            } else if (KeyAliases.isOrdres(identite, alias) && cles.estInvalidee(alias)) {
                EtatCleProvisionnement(alias, StatutCle.INVALIDEE, niveauMateriel = niveau)
            } else {
                val cert = cles.certificatActuel(alias)
                if (cert == null) {
                    EtatCleProvisionnement(alias, StatutCle.NON_CERTIFIEE, niveauMateriel = niveau)
                } else {
                    val expire = cert.notAfter.toInstant()
                    val renouvelerDes = expire.minus(margeRenouvellement)
                    val statut = when {
                        !now.isBefore(expire) -> StatutCle.EXPIRE
                        !now.isBefore(renouvelerDes) -> StatutCle.A_RENOUVELER
                        else -> StatutCle.VALIDE
                    }
                    EtatCleProvisionnement(alias, statut, niveau, expire, renouvelerDes)
                }
            }
        }

    private fun erreur(message: String, caEmpreinteEpinglee: String?, now: Instant): ProvisionnementState =
        ProvisionnementState(
            phase = PhaseProvisionnement.ERREUR,
            message = message,
            caEmpreinteEpinglee = caEmpreinteEpinglee,
            derniereErreur = message,
            horodatage = now,
        )
}
