package ca.technomagniaque.agentbus.federation

import android.content.Context
import ca.technomagniaque.agentbus.mqtt.Endpoint
import ca.technomagniaque.agentbus.mqtt.EndpointSelector
import ca.technomagniaque.agentbus.provisionnement.QrInscription
import java.security.cert.X509Certificate

/** Levée quand la configuration de fédération stockée est corrompue ou illisible (fichier conservé tel quel). */
class FederationIllisibleException(message: String, cause: Throwable? = null) :
    IllegalStateException(message, cause)

/** Stockage local (sans secret) de la configuration de fédération multi-zones (ajout par JSON). */
class FederationStore(context: Context) {
    private val prefs = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)

    /** Retourne la configuration enregistrée, `null` si absente, ou lève [FederationIllisibleException] sans modifier le fichier. */
    fun chargerExistante(): ConfigurationFederation? {
        if (!prefs.contains(KEY_CONFIG_JSON)) return null
        val raw = prefs.getString(KEY_CONFIG_JSON, null)
            ?: throw FederationIllisibleException("Configuration de fédération illisible (valeur nulle) ; fichier conservé tel quel.")
        if (raw.isBlank()) {
            throw FederationIllisibleException("Configuration de fédération vide ou corrompue ; fichier conservé tel quel.")
        }
        return try {
            ConfigurationFederation.parse(raw)
        } catch (e: Exception) {
            throw FederationIllisibleException(
                "Configuration de fédération illisible (${e.message}) ; fichier conservé tel quel.",
                e,
            )
        }
    }

    /** Retourne la configuration enregistrée ou le défaut uniquement si aucune configuration n'existe encore. */
    fun chargerOuDefaut(caDefaut: X509Certificate, brokerActuel: Endpoint = EndpointSelector.INTERNET): ConfigurationFederation =
        chargerExistante() ?: defaut(caDefaut, brokerActuel)

    /** Enregistre la configuration, sauf si le fichier existant est illisible (préserve alors le fichier et ses révocations). */
    fun enregistrer(config: ConfigurationFederation) {
        if (prefs.contains(KEY_CONFIG_JSON)) {
            chargerExistante()
        }
        prefs.edit().putString(KEY_CONFIG_JSON, config.toJson()).apply()
    }

    private fun defaut(caDefaut: X509Certificate, brokerActuel: Endpoint): ConfigurationFederation =
        ConfigurationFederation.localeParDefaut(
            caSha256 = QrInscription.sha256Certificat(caDefaut),
            brokerEndpoint = brokerActuel,
        )

    companion object {
        private const val PREFS_NAME = "agentbus_federation"
        private const val KEY_CONFIG_JSON = "config_json_v1"
    }
}
