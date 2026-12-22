package ca.technomagniaque.agentbus.provisionnement

import ca.technomagniaque.agentbus.crypto.NiveauMaterielCle
import java.time.Instant

/** Défi anti-rejeu fourni par le service d'inscription pour lier l'attestation de clé StrongBox. */
data class DefiInscription(val defi: ByteArray, val expire: Instant) {
    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is DefiInscription) return false
        return defi.contentEquals(other.defi) && expire == other.expire
    }

    override fun hashCode(): Int = 31 * defi.contentHashCode() + expire.hashCode()
}

/** Demande d'émission pour une clé matérielle (attestation Android, CSR PKCS#10 et niveau matériel obtenu). */
data class DemandeCle(
    val alias: String,
    val cn: String,
    val csrPem: String,
    val attestationPem: String,
    val niveauMateriel: NiveauMaterielCle,
)

/** Inscription initiale atomique avec un seul code à usage unique pour l'ensemble des clés. */
data class RequeteInscription(
    val codeInscription: String,
    val defi: ByteArray,
    val cles: List<DemandeCle>,
) {
    override fun toString(): String =
        "RequeteInscription(codeInscription=***REMOVED***, defiLen=${defi.size}, cles=${cles.map { it.alias }})"
}

/** Renouvellement avant expiration par mTLS avec le certificat courant (sans code QR). */
data class RequeteRenouvellement(
    val alias: String,
    val cn: String,
    val csrPem: String,
    val attestationPem: String?,
    val certificatActuelPem: ByteArray,
)

/** Réponse signée du service : certificat de l'AC (vérifié contre l'empreinte épinglée) + feuilles PEM par alias. */
data class ReponseInscription(
    val caPem: ByteArray,
    val certificats: Map<String, ByteArray>,
)

sealed class ResultatDefi {
    class Ok(val defi: DefiInscription) : ResultatDefi()
    class Refus(val codeErreur: String, val message: String) : ResultatDefi()
    class ErreurReseau(val message: String) : ResultatDefi()
}

sealed class ResultatInscription {
    class Ok(val reponse: ReponseInscription) : ResultatInscription()
    class Refus(val codeErreur: String, val message: String) : ResultatInscription()
    class ErreurReseau(val message: String) : ResultatInscription()
}

/**
 * Interface abstraite du service d'inscription (E3).
 *
 * **Le protocole réseau réel reste à brancher au lot d'inscription.**
 * Seule une implémentation de test en mémoire (`FauxServiceInscription`, dans `src/test/`) existe
 * aujourd'hui : aucun outil de test n'est embarqué dans l'APK.
 */
interface ServiceInscription {
    fun obtenirDefi(codeInscription: String): ResultatDefi
    fun inscrire(requete: RequeteInscription): ResultatInscription
    fun renouveler(requete: RequeteRenouvellement): ResultatInscription
}

/** Planificateur injectable de renouvellement avant expiration (pas d'API Android figée avant l'étape C). */
interface PlanificateurRenouvellement {
    fun planifier(alias: String, declencherA: Instant)
    fun annuler(alias: String)
}
