package ca.technomagniaque.agentbus.provisionnement

import android.content.Context
import ca.technomagniaque.agentbus.crypto.KeyAliases
import ca.technomagniaque.agentbus.crypto.KeystoreManager
import ca.technomagniaque.agentbus.crypto.NiveauMaterielCle
import ca.technomagniaque.agentbus.crypto.Pkcs10CsrBuilder
import ca.technomagniaque.agentbus.federation.MaZoneStore
import java.security.PublicKey
import java.security.cert.X509Certificate
import java.time.Instant

/** Planificateur injectable de renouvellement silencieux avant expiration. */
interface PlanificateurRenouvellement {
    fun planifier(alias: String, declencherA: Instant)
    fun annuler(alias: String)
}

/** Accès abstrait aux clés matérielles et aux chaînes de certificats (testable JVM sans Keystore Android). */
interface FournisseurClesInscription {
    val identiteMachine: String
    fun existe(alias: String): Boolean
    fun estInvalidee(alias: String): Boolean
    fun estCertifieeEnService(alias: String): Boolean
    fun assurerCleMaterielle(alias: String, defi: ByteArray): NiveauMaterielCle
    fun niveauMateriel(alias: String): NiveauMaterielCle?
    fun construireCsrPem(alias: String): String
    fun clePublique(alias: String): PublicKey
    fun certificatActuel(alias: String): X509Certificate?
    fun importerChaine(alias: String, chaine: Array<X509Certificate>)
}

/**
 * Adaptateur Android Keystore neutre pour [FournisseurClesInscription] (A14, A24, A27, A36).
 *
 * Une clé n'est considérée « en service » **que** si la [MaZone] enregistrée dans [MaZoneStore]
 * cite explicitement son alias : sur un vrai appareil, Android Keystore place déjà la chaîne
 * d'attestation (`>= 2` certificats) dans l'alias dès la création, avant toute acceptation.
 */
class AndroidFournisseurCles(
    override val identiteMachine: String,
    private val km: KeystoreManager = KeystoreManager(),
    private val cleEnService: (String) -> Boolean,
) : FournisseurClesInscription {

    constructor(
        context: Context,
        identiteMachine: String,
        km: KeystoreManager = KeystoreManager(),
    ) : this(
        identiteMachine = identiteMachine,
        km = km,
        cleEnService = { alias -> estAliasEnServiceDansZone(context, alias) },
    )

    companion object {
        fun estAliasEnService(zone: ca.technomagniaque.agentbus.federation.MaZone?, alias: String): Boolean =
            zone != null && (zone.aliasCleTls == alias || zone.aliasCleOrdres == alias)

        fun estAliasEnServiceDansZone(context: Context, alias: String): Boolean {
            val zone = runCatching { MaZoneStore(context).charger() }.getOrNull()
            return estAliasEnService(zone, alias)
        }
    }

    override fun existe(alias: String): Boolean = km.exists(alias)
    override fun estInvalidee(alias: String): Boolean = km.estInvalidee(alias)
    override fun estCertifieeEnService(alias: String): Boolean = cleEnService(alias)

    override fun assurerCleMaterielle(alias: String, defi: ByteArray): NiveauMaterielCle =
        km.ensureKey(
            identiteMachine = identiteMachine,
            alias = alias,
            attestationChallenge = defi,
            cleCertifieeEnService = estCertifieeEnService(alias),
        )

    override fun niveauMateriel(alias: String): NiveauMaterielCle? =
        if (!km.exists(alias)) null else runCatching { km.niveauMateriel(alias) }.getOrNull()

    override fun construireCsrPem(alias: String): String {
        require(!KeyAliases.isOrdres(identiteMachine, alias)) {
            "la clé d'ordres n'envoie pas de CSR (§ 7 : attestation seule)"
        }
        val der = Pkcs10CsrBuilder.buildDer(
            KeyAliases.commonName(identiteMachine, alias),
            km.publicKey(alias),
            km.signature(alias),
        )
        return Pkcs10CsrBuilder.toPem(der)
    }

    override fun clePublique(alias: String): PublicKey = km.publicKey(alias)

    override fun certificatActuel(alias: String): X509Certificate? =
        km.certificateChain(alias).firstOrNull()

    override fun importerChaine(alias: String, chaine: Array<X509Certificate>) =
        km.importerChaine(alias, chaine)
}
