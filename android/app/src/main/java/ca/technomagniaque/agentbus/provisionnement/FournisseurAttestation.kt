package ca.technomagniaque.agentbus.provisionnement

import ca.technomagniaque.agentbus.crypto.CertificateChainValidator
import ca.technomagniaque.agentbus.crypto.KeystoreManager

/**
 * Attestation matérielle structurée pour le protocole § 7 :
 * `{"genre":"android","donnees":"<chaîne PEM, feuille d'abord>"}`.
 */
data class AttestationAppareil(
    val genre: String,
    val donnees: String,
) {
    fun toJsonMap(): Map<String, Any?> = linkedMapOf(
        "genre" to genre,
        "donnees" to donnees,
    )
}

/**
 * Abstraction du genre d'attestation matérielle (ex. `"android"` aujourd'hui, `"apple"` plus tard)
 * afin d'isoler la plateforme de la logique d'inscription § 7.
 */
interface FournisseurAttestationAppareil {
    val genre: String
    fun preparerAttestation(alias: String): AttestationAppareil
}

/** Implémentation Android Keystore : exporte la chaîne PEM feuille d'abord. */
class AndroidAttestationAppareil(
    private val km: KeystoreManager,
) : FournisseurAttestationAppareil {
    override val genre: String = GENRE_ANDROID

    override fun preparerAttestation(alias: String): AttestationAppareil {
        val chaine = km.certificateChain(alias)
        require(chaine.isNotEmpty()) { "chaîne d'attestation Keystore absente pour $alias" }
        return AttestationAppareil(
            genre = genre,
            donnees = CertificateChainValidator.toPem(chaine),
        )
    }

    companion object {
        const val GENRE_ANDROID = "android"
    }
}
