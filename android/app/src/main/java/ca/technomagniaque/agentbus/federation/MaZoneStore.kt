package ca.technomagniaque.agentbus.federation

import android.content.Context
import java.io.File

/** Bilan structuré d'une réinitialisation complète (A28 : erreurs attrapées, détail de ce qui a été effacé). */
data class ResultatReinitialisationZone(
    val reussi: Boolean,
    val message: String,
    val serviceArrete: Boolean,
    val etatRemisAZero: Boolean,
    val clesEffacees: Boolean,
    val reglagesEffaces: Boolean,
    val zoneEffacee: Boolean,
)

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
class MaZoneStore(private val context: Context) {
    private val prefs = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
    private fun fichierConfiance(): File? = runCatching { context.filesDir }.getOrNull()?.let { File(it, NOM_CONFIANCE) }

    private fun ecrireConfianceAtomique(texte: String) {
        val cible = fichierConfiance() ?: return
        val tmp = File(cible.parentFile, "$NOM_CONFIANCE.tmp")
        tmp.writeText(texte, Charsets.UTF_8)
        check(tmp.renameTo(cible)) { "écriture atomique de $NOM_CONFIANCE impossible" }
    }

    private fun effacerConfiance() {
        val cible = fichierConfiance() ?: return
        File(cible.parentFile, "$NOM_CONFIANCE.tmp").delete()
        cible.delete()
    }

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
        ecrireConfianceAtomique(zone.confianceJson)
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
        ecrireConfianceAtomique(zone.confianceJson)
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
        effacerConfiance()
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
        effacerConfiance()
        check(prefs.edit().clear().commit()) {
            "effacement de la configuration de zone impossible"
        }
    }

    /**
     * Exécute la réinitialisation complète sans lever d'exception technique (A28) :
     * suit l'état exact de chaque étape et décrit ce qui a été effacé ou non en cas d'erreur.
     */
    fun executerReinitialisationSure(
        confirmationExplicite: Boolean,
        attendreArretService: () -> Boolean,
        remettreEtatAZero: () -> Unit,
        effacerToutesLesCles: () -> Unit,
        effacerReglages: () -> Unit = {},
    ): ResultatReinitialisationZone {
        if (!confirmationExplicite) {
            return ResultatReinitialisationZone(
                reussi = false,
                message = "Confirmation explicite requise : rien n'a été effacé.",
                serviceArrete = false,
                etatRemisAZero = false,
                clesEffacees = false,
                reglagesEffaces = false,
                zoneEffacee = false,
            )
        }

        fun bilanPartiel(
            motif: String,
            serviceArrete: Boolean,
            etatRemisAZero: Boolean,
            clesEffacees: Boolean,
            reglagesEffaces: Boolean,
            zoneEffacee: Boolean,
        ): ResultatReinitialisationZone {
            val effaces = buildList {
                if (clesEffacees) add("clés effacées")
                if (reglagesEffaces) add("réglages effacés")
                if (zoneEffacee) add("zone effacée")
            }
            val conserves = buildList {
                if (!clesEffacees) add("clés")
                if (!reglagesEffaces) add("réglages")
                if (!zoneEffacee) add("zone")
            }
            val resume = if (effaces.isEmpty()) {
                "Rien n'a été effacé (${conserves.joinToString(", ")} conservés)."
            } else {
                "Effacement partiel — déjà effectué : ${effaces.joinToString(", ")} ; non effacé : ${conserves.joinToString(", ")}."
            }
            return ResultatReinitialisationZone(
                reussi = false,
                message = "$motif $resume Vous pouvez réessayer.",
                serviceArrete = serviceArrete,
                etatRemisAZero = etatRemisAZero,
                clesEffacees = clesEffacees,
                reglagesEffaces = reglagesEffaces,
                zoneEffacee = zoneEffacee,
            )
        }

        val arretOk = try {
            attendreArretService()
        } catch (e: java.util.concurrent.CancellationException) {
            throw e
        } catch (e: Exception) {
            return bilanPartiel(
                "Erreur à l'arrêt du service (${e.message ?: e::class.java.simpleName}).",
                serviceArrete = false, etatRemisAZero = false, clesEffacees = false, reglagesEffaces = false, zoneEffacee = false,
            )
        }
        if (!arretOk) {
            return bilanPartiel(
                "Le service de connexion ne s'est pas arrêté à temps.",
                serviceArrete = false, etatRemisAZero = false, clesEffacees = false, reglagesEffaces = false, zoneEffacee = false,
            )
        }

        try {
            remettreEtatAZero()
        } catch (e: java.util.concurrent.CancellationException) {
            throw e
        } catch (e: Exception) {
            return bilanPartiel(
                "Impossible de remettre l'état en mémoire à zéro (${e.message ?: e::class.java.simpleName}).",
                serviceArrete = true, etatRemisAZero = false, clesEffacees = false, reglagesEffaces = false, zoneEffacee = false,
            )
        }

        try {
            effacerToutesLesCles()
        } catch (e: java.util.concurrent.CancellationException) {
            throw e
        } catch (e: Exception) {
            return bilanPartiel(
                "Impossible d'effacer les clés matérielles (${e.message ?: e::class.java.simpleName}).",
                serviceArrete = true, etatRemisAZero = true, clesEffacees = false, reglagesEffaces = false, zoneEffacee = false,
            )
        }

        try {
            effacerReglages()
        } catch (e: java.util.concurrent.CancellationException) {
            throw e
        } catch (e: Exception) {
            return bilanPartiel(
                "Impossible d'effacer les réglages locaux (${e.message ?: e::class.java.simpleName}).",
                serviceArrete = true, etatRemisAZero = true, clesEffacees = true, reglagesEffaces = false, zoneEffacee = false,
            )
        }

        val zoneCommit = try {
            effacerConfiance()
            prefs.edit().clear().commit()
        } catch (e: java.util.concurrent.CancellationException) {
            throw e
        } catch (e: Exception) {
            return bilanPartiel(
                "Impossible d'effacer la configuration de la zone (${e.message ?: e::class.java.simpleName}).",
                serviceArrete = true, etatRemisAZero = true, clesEffacees = true, reglagesEffaces = true, zoneEffacee = false,
            )
        }
        if (!zoneCommit) {
            return bilanPartiel(
                "Échec de l'enregistrement lors de l'effacement de la zone.",
                serviceArrete = true, etatRemisAZero = true, clesEffacees = true, reglagesEffaces = true, zoneEffacee = false,
            )
        }

        return ResultatReinitialisationZone(
            reussi = true,
            message = "Zone, clés et réglages effacés.",
            serviceArrete = true,
            etatRemisAZero = true,
            clesEffacees = true,
            reglagesEffaces = true,
            zoneEffacee = true,
        )
    }

    companion object {
        private const val PREFS_NAME = "agentbus_ma_zone"
        private const val KEY_ZONE_JSON = "ma_zone_json_v1"
        const val NOM_CONFIANCE = "confiance.json"
    }
}
