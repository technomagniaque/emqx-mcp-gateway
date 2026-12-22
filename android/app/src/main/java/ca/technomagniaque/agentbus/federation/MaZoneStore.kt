package ca.technomagniaque.agentbus.federation

import android.content.Context

/** Levée quand la configuration de la zone enregistrée est corrompue ou illisible (conservée intacte). */
class ZoneIllisibleException(message: String, cause: Throwable? = null) :
    IllegalStateException(message, cause)

/** Levée quand une seconde zone tente d'écraser une zone déjà jointe (A6 : une seule zone par téléphone). */
class ZoneDejaJointeException(message: String) : IllegalStateException(message)

/**
 * Stockage local (sans secret) de l'unique zone du propriétaire ([MaZone]).
 *
 * - Application neuve : [charger] retourne `null` (aucune zone ni AC intégrée).
 * - Zone illisible (A13) : lève [ZoneIllisibleException] sans jamais remplacer le fichier.
 * - Seconde invitation (A6) : [enregistrerNouvelleZone] refuse sans rien modifier.
 * - « Quitter cette zone » : action explicite confirmée qui efface clés, réglages et zone.
 */
class MaZoneStore(context: Context) {
    private val prefs = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)

    fun charger(): MaZone? {
        if (!prefs.contains(KEY_ZONE_JSON)) return null
        val raw = prefs.getString(KEY_ZONE_JSON, null)
            ?: throw ZoneIllisibleException("Configuration de la zone illisible (valeur nulle) ; fichier conservé tel quel.")
        if (raw.isBlank()) {
            throw ZoneIllisibleException("Configuration de la zone vide ou corrompue ; fichier conservé tel quel.")
        }
        return try {
            MaZone.parse(raw)
        } catch (e: Exception) {
            throw ZoneIllisibleException("Configuration de la zone illisible (${e.message}) ; fichier conservé tel quel.", e)
        }
    }

    fun verifierNouvelleZoneAutorisee() {
        val existante = charger()
        if (existante != null) {
            throw ZoneDejaJointeException(
                "Ce téléphone est déjà inscrit dans la zone « ${existante.nomZone} ». " +
                    "Utilisez « Quitter cette zone » avant d'en rejoindre une autre."
            )
        }
    }

    fun enregistrerNouvelleZone(zone: MaZone) {
        verifierNouvelleZoneAutorisee()
        check(prefs.edit().putString(KEY_ZONE_JSON, zone.toJson()).commit()) {
            "enregistrement de la zone impossible"
        }
    }

    fun mettreAJourZoneExistante(zone: MaZone) {
        val existante = charger()
            ?: throw IllegalStateException("aucune zone configurée à mettre à jour")
        if (existante.zoneId != zone.zoneId ||
            !existante.caSha256.equals(zone.caSha256, ignoreCase = true) ||
            existante.identiteMachine != zone.identiteMachine
        ) {
            throw ZoneDejaJointeException(
                "mise à jour refusée : identité, zone ou AC différente de « ${existante.nomZone} »"
            )
        }
        check(prefs.edit().putString(KEY_ZONE_JSON, zone.toJson()).commit()) {
            "mise à jour de la zone impossible"
        }
    }

    /**
     * Action explicite et confirmée : supprime les clés matérielles et tous les réglages de la zone,
     * puis remet l'application dans son état vide initial (« Rejoindre une zone »).
     */
    fun quitterZone(
        confirmationExplicite: Boolean,
        effacerCles: (MaZone?) -> Unit,
        effacerReglages: () -> Unit = {},
    ) {
        require(confirmationExplicite) { "confirmation explicite requise pour quitter cette zone" }
        val courante = runCatching { charger() }.getOrNull()
        effacerCles(courante)
        effacerReglages()
        check(prefs.edit().remove(KEY_ZONE_JSON).commit()) {
            "effacement de la configuration de zone impossible"
        }
    }

    /**
     * Orchestration sûre de « Quitter cette zone » et « Effacer et recommencer » (A20, A21) :
     * 1. attend l'arrêt réel du service ;
     * 2. remet l'état en mémoire à zéro (messages et agents compris) ;
     * 3. efface toutes les clés et réglages puis supprime la configuration de zone (même illisible).
     */
    fun reinitialiserZone(
        confirmationExplicite: Boolean,
        attendreArretService: () -> Boolean,
        remettreEtatAZero: () -> Unit,
        effacerToutesLesCles: () -> Unit,
        effacerReglages: () -> Unit = {},
    ) {
        require(confirmationExplicite) { "confirmation explicite requise pour réinitialiser la zone" }
        check(attendreArretService()) { "le service de connexion ne s'est pas arrêté à temps" }
        remettreEtatAZero()
        effacerToutesLesCles()
        effacerReglages()
        check(prefs.edit().clear().commit()) {
            "effacement de la configuration de zone impossible"
        }
    }

    companion object {
        private const val PREFS_NAME = "agentbus_ma_zone"
        private const val KEY_ZONE_JSON = "ma_zone_json_v1"
    }
}
