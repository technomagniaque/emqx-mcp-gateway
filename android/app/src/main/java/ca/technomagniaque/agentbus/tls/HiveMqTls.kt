package ca.technomagniaque.agentbus.tls

import com.hivemq.client.mqtt.MqttClient
import io.netty.handler.ssl.SslContext

/**
 * Injection d'un [SslContext] Netty dans HiveMQ MQTT Client **1.3.3** (version épinglée).
 *
 * L'API publique de HiveMQ ne permet pas de choisir le fournisseur JSSE : `MqttSslInitializer` crée son
 * contexte avec `SslContextBuilder.forClient()` (fournisseur par défaut = Conscrypt sur Android), sauf si
 * `MqttClientConfig.getCurrentSslContext()` en contient déjà un. `MqttClientConfig.setCurrentSslContext`
 * est une méthode **publique** de la classe interne ; HiveMQ ne remet ce contexte à `null` que si la
 * configuration de transport change (`setCurrentTransportConfig` avec une configuration différente).
 *
 * Conditions d'usage : le client doit être construit avec `sslConfig()` (sans quoi HiveMQ n'ajoute pas
 * de TLS), sans changer de transport à la reconnexion. [inject] vérifie que le contexte est bien en place.
 * Test : `PostQuantumTlsTest.hivemqUtiliseLeContexteInjecte`.
 */
object HiveMqTls {

    fun inject(client: MqttClient, context: SslContext) {
        val config = client.config as? com.hivemq.client.internal.mqtt.MqttClientConfig
            ?: throw IllegalStateException("HiveMQ : configuration interne inattendue (${client.config.javaClass.name})")
        check(config.currentTransportConfig.rawSslConfig != null) { "HiveMQ : client construit sans TLS" }
        config.currentSslContext = context
        check(config.currentSslContext === context) { "HiveMQ : injection du contexte TLS refusée" }
    }
}
