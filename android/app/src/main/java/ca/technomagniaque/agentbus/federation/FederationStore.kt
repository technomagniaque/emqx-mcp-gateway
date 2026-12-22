package ca.technomagniaque.agentbus.federation

import android.content.Context
import ca.technomagniaque.agentbus.mqtt.Endpoint
import ca.technomagniaque.agentbus.mqtt.EndpointSelector
import java.security.cert.X509Certificate
import ca.technomagniaque.agentbus.provisionnement.QrInscription

/** Stockage local (sans secret) de la configuration de fédération multi-zones (ajout par JSON). */
class FederationStore(context: Context) {
    private val prefs = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)

    fun chargerOuDefaut(caDefaut: X509Certificate, brokerActuel: Endpoint = EndpointSelector.INTERNET): ConfigurationFederation {
        val raw = prefs.getString(KEY_CONFIG_JSON, null)
        if (!raw.isNullOrBlank()) {
            return try {
                ConfigurationFederation.parse(raw)
            } catch (_: Exception) {
                defaut(caDefaut, brokerActuel)
            }
        }
        return defaut(caDefaut, brokerActuel)
    }

    fun enregistrer(config: ConfigurationFederation) {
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
