package ca.technomagniaque.agentbus.provisionnement

import ca.technomagniaque.agentbus.crypto.CertificateChainValidator
import ca.technomagniaque.agentbus.crypto.EnrolementFormat
import ca.technomagniaque.agentbus.crypto.KeyAliases
import java.security.PublicKey
import java.security.cert.X509Certificate
import java.time.Clock
import java.time.Duration
import java.time.Instant
import java.util.Date

/** Accès abstrait aux clés StrongBox et au stockage des chaînes (testable JVM sans Android Keystore). */
interface FournisseurClesInscription {
    fun existe(alias: String): Boolean
    fun estInvalidee(alias: String): Boolean
    fun aliasOrdresCourant(): String
    fun prochaineGenerationOrdres(): String
    fun assurerCleStrongBox(alias: String, defi: ByteArray)
    fun estStrongBox(alias: String): Boolean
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
    val strongBox: Boolean,
    val valideJusquAu: Instant? = null,
    val renouvelerDes: Instant? = null,
)

data class ProvisionnementState(
    val phase: PhaseProvisionnement = PhaseProvisionnement.NON_INSCRIT,
    val message: String = "non inscrit (protocole d'inscription en attente de l'étape C)",
    val caEmpreinteEpinglee: String? = null,
    val cles: Map<String, EtatCleProvisionnement> = emptyMap(),
    val derniereErreur: String? = null,
    val horodatage: Instant? = null,
)

/**
 * Orchestration pure du provisionnement automatique sans `adb` (E3) :
 * - valide le QR code v1 (non expiré, HTTPS, empreinte AC SHA-256) ;
 * - récupère un défi anti-rejeu (>= 16 octets) ;
 * - crée/assure les clés StrongBox (`tls` + `ordres` avec rotation si invalidée, aucune suppression) ;
 * - vérifie ECDSA uniquement (pas de RSA), attache attestation + CSR PKCS#10 existante ;
 * - valide la chaîne reçue contre l'AC **épinglée** et [CertificateChainValidator] de façon atomique ;
 * - planifie et exécute le renouvellement automatique avant expiration (horloge injectable).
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

    /** Inscription initiale complète à partir d'un [QrInscription] validé. */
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

        return validerEtImporter(cibles, reponse, qr.caSha256, now, "inscription terminée sans adb")
    }

    /** Vérifie chaque clé et renouvelle celles qui entrent dans [margeRenouvellement]. */
    fun verifierEtRenouvelerSiNecessaire(caEmpreinteEpinglee: String): ProvisionnementState {
        val now = clock.instant()
        val aliases = listOf(KeyAliases.TLS, cles.aliasOrdresCourant())
        val erreurs = mutableListOf<String>()
        var reinscriptionRequise = false

        for (alias in aliases) {
            if (!cles.existe(alias) || (KeyAliases.isOrdres(alias) && cles.estInvalidee(alias))) {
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
                message = "nouveau QR d'inscription requis (clé absente, invalidée ou certificat expiré)",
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
            cn = KeyAliases.commonName(alias),
            csrPem = csrPem,
            attestationPem = try { cles.chaineAttestationPem(alias) } catch (_: Exception) { null },
            certificatActuelPem = EnrolementFormat.toPem(listOf(actuel)).toByteArray(Charsets.US_ASCII),
        )
        val reponse = when (val r = service.renouveler(req)) {
            is ResultatInscription.Ok -> r.reponse
            is ResultatInscription.Refus -> return "$alias : renouvellement refusé (${r.codeErreur}) : ${r.message}"
            is ResultatInscription.ErreurReseau -> return "$alias : réseau (renouvellement) : ${r.message}"
        }
        val etat = validerEtImporter(listOf(alias), reponse, caEmpreinteEpinglee, now, "renouvellement effectué")
        return etat.derniereErreur
    }

    private fun preparerCles(defi: ByteArray): List<String> {
        val ordresBase = cles.aliasOrdresCourant()
        val ordresCible = if (cles.existe(ordresBase) && cles.estInvalidee(ordresBase)) {
            cles.prochaineGenerationOrdres()
        } else {
            ordresBase
        }
        val cibles = listOf(KeyAliases.TLS, ordresCible)
        for (alias in cibles) {
            cles.assurerCleStrongBox(alias, defi)
            check(cles.estStrongBox(alias)) { "clé $alias hors StrongBox (refusé)" }
            verifierEcdsa(alias)
        }
        return cibles
    }

    private fun verifierEcdsa(alias: String) {
        val pub = cles.clePublique(alias)
        require(pub.algorithm == "EC") { "clé ECDSA requise pour $alias (reçu ${pub.algorithm}, pas de RSA)" }
    }

    private fun construireDemandes(aliases: List<String>): List<DemandeCle> = aliases.map { alias ->
        DemandeCle(
            alias = alias,
            cn = KeyAliases.commonName(alias),
            csrPem = cles.construireCsrPem(alias),
            attestationPem = cles.chaineAttestationPem(alias),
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

        // Validation atomique : on vérifie chaque feuille avant d'importer la première chaîne.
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
                    commonName = KeyAliases.commonName(alias),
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
            cles = collecterEtatsCles(aliases, now),
            horodatage = now,
        )
    }

    private fun collecterEtatsCles(aliases: List<String>, now: Instant): Map<String, EtatCleProvisionnement> =
        aliases.associateWith { alias ->
            if (!cles.existe(alias)) {
                EtatCleProvisionnement(alias, StatutCle.ABSENTE, strongBox = false)
            } else if (KeyAliases.isOrdres(alias) && cles.estInvalidee(alias)) {
                EtatCleProvisionnement(alias, StatutCle.INVALIDEE, strongBox = cles.estStrongBox(alias))
            } else {
                val cert = cles.certificatActuel(alias)
                if (cert == null) {
                    EtatCleProvisionnement(alias, StatutCle.NON_CERTIFIEE, strongBox = cles.estStrongBox(alias))
                } else {
                    val expire = cert.notAfter.toInstant()
                    val renouvelerDes = expire.minus(margeRenouvellement)
                    val statut = when {
                        !now.isBefore(expire) -> StatutCle.EXPIRE
                        !now.isBefore(renouvelerDes) -> StatutCle.A_RENOUVELER
                        else -> StatutCle.VALIDE
                    }
                    EtatCleProvisionnement(alias, statut, cles.estStrongBox(alias), expire, renouvelerDes)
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
