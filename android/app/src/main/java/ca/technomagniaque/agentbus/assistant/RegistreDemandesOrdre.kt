package ca.technomagniaque.agentbus.assistant

import java.security.SecureRandom
import java.time.Clock
import java.time.Duration
import java.time.Instant
import java.util.Base64
import java.util.concurrent.ConcurrentHashMap

/**
 * Registre en mémoire des demandes d'ordre créées dans l'application (ex. par AppFunctions) :
 * - identifiées par un jeton aléatoire de 256 bits encodé en base64url ;
 * - valables **2 minutes** ;
 * - **usage unique** : la consommation retire la demande de façon atomique.
 *
 * Aucun destinataire ni texte d'ordre ne transite par un `Intent` externe.
 */
object RegistreDemandesOrdre {
    val DUREE_VALIDITE: Duration = Duration.ofMinutes(2)
    private const val TAILLE_JETON_OCTETS = 32
    private const val MAX_ENTREES = 32

    private data class Entree(
        val demande: DemandeConfirmationBiometrique,
        val expireA: Instant,
    )

    private val rng = SecureRandom()
    private val entrees = ConcurrentHashMap<String, Entree>()

    @Volatile
    internal var clock: Clock = Clock.systemUTC()

    fun enregistrer(demande: DemandeConfirmationBiometrique): String {
        val now = clock.instant()
        purgerExpirees(now)
        while (entrees.size >= MAX_ENTREES) {
            val plusAncienne = entrees.entries.minByOrNull { it.value.expireA }?.key ?: break
            entrees.remove(plusAncienne)
        }
        val octets = ByteArray(TAILLE_JETON_OCTETS).also { rng.nextBytes(it) }
        val jeton = Base64.getUrlEncoder().withoutPadding().encodeToString(octets)
        entrees[jeton] = Entree(demande, now.plus(DUREE_VALIDITE))
        return jeton
    }

    /** Retire et renvoie la demande si [jeton] existe et n'a pas expiré ; `null` sinon. */
    fun consommer(jeton: String?): DemandeConfirmationBiometrique? {
        if (jeton.isNullOrBlank()) return null
        val entree = entrees.remove(jeton) ?: return null
        return if (!clock.instant().isAfter(entree.expireA)) entree.demande else null
    }

    fun viderPourTest() {
        entrees.clear()
        clock = Clock.systemUTC()
    }

    private fun purgerExpirees(now: Instant) {
        entrees.entries.removeIf { now.isAfter(it.value.expireA) }
    }
}
