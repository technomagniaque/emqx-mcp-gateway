package ca.technomagniaque.agentbus.mqtt

import ca.technomagniaque.agentbus.tls.ClientIdentity
import ca.technomagniaque.agentbus.tls.ClientIdentityKeyManager
import ca.technomagniaque.agentbus.tls.HiveMqTls
import ca.technomagniaque.agentbus.tls.PostQuantumTls
import ca.technomagniaque.agentbus.tls.TlsHandshakeInfo
import com.hivemq.client.mqtt.MqttClient
import com.hivemq.client.mqtt.mqtt5.Mqtt5AsyncClient
import com.hivemq.client.mqtt.mqtt5.Mqtt5ClientBuilder
import io.netty.channel.Channel
import java.net.InetAddress
import java.security.KeyStore
import java.security.Principal
import java.security.Provider
import java.security.cert.X509Certificate
import java.util.concurrent.TimeUnit
import javax.net.ssl.TrustManagerFactory

/** Accès mTLS d'une zone : identité TLS matérielle et fournisseur de signature Keystore. */
class InternetAccess(
    val identity: ClientIdentity,
    val alternateSigner: Provider?,
)

/** Construction d'un client HiveMQ MQTT 5 en mTLS post-quantique pour une passerelle de zone. */
object MqttClients {

    /** Ne fait confiance qu'aux ancres fournies, avec le fournisseur JSSE par défaut. */
    fun trustOnly(cas: List<X509Certificate>): TrustManagerFactory {
        require(cas.isNotEmpty()) { "au moins une ancre de confiance est requise" }
        val ks = KeyStore.getInstance(KeyStore.getDefaultType()).apply {
            load(null, null)
            cas.forEachIndexed { idx, ca -> setCertificateEntry("zone-ca-$idx", ca) }
        }
        return TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm()).apply { init(ks) }
    }

    fun trustOnly(ca: X509Certificate): TrustManagerFactory = trustOnly(listOf(ca))

    /**
     * Connexion mTLS post-quantique (`X25519MLKEM768` seul) injectée dans HiveMQ.
     *
     * Si [targetAddress] est fourni (résolution double pile), HiveMQ ouvre la socket vers ces
     * octets IPv6 ou IPv4 tout en conservant `endpoint.host` pour le SNI.
     * Pour une passerelle de zone (§ 4), [trustAnchors] porte les ancres hors ligne (`ac_pem`),
     * [verifierHote] vaut `false` et [verifierServeur] contrôle le certificat avant CONNECT.
     */
    fun internet(
        endpoint: Endpoint,
        clientId: String,
        ca: X509Certificate,
        access: InternetAccess,
        onDisconnected: (Throwable) -> Unit = {},
        onHandshake: (TlsHandshakeInfo) -> Unit,
        onRejected: (String) -> Unit,
        targetAddress: InetAddress? = null,
        onChannel: (Channel) -> Unit = {},
        trustAnchors: List<X509Certificate> = listOf(ca),
        verifierHote: Boolean = true,
        verifierServeur: ((X509Certificate) -> String)? = null,
        expectedClientIssuers: List<Principal> = listOf(ca.subjectX500Principal),
    ): Mqtt5AsyncClient {
        val provider = PostQuantumTls.jsseProvider(access.alternateSigner)
        val keyManager = ClientIdentityKeyManager(access.identity, expectedClientIssuers)
        val ssl = PostQuantumTls.sslContext(trustAnchors, keyManager, provider)
        val transport = base(clientId, onDisconnected).transportConfig()
        val addressed = if (targetAddress != null) {
            transport.serverAddress(DualStackResolver.targetSocketAddress(endpoint, targetAddress))
        } else {
            transport.serverHost(endpoint.host).serverPort(endpoint.port)
        }
        val client = addressed
            .sslConfig()
                .trustManagerFactory(trustOnly(trustAnchors))
                .hostnameVerifier(PostQuantumTls.CONFIRMED_SESSION_VERIFIER)
                .protocols(listOf(PostQuantumTls.PROTOCOL))
                .applySslConfig()
            .socketConnectTimeout(DualStackResolver.SOCKET_CONNECT_TIMEOUT_S, TimeUnit.SECONDS)
            .mqttConnectTimeout(DualStackResolver.MQTT_CONNECT_TIMEOUT_S, TimeUnit.SECONDS)
            .applyTransportConfig()
            .buildAsync()
        HiveMqTls.inject(
            client,
            PostQuantumTls.nettyContext(
                sslContext = ssl,
                onHandshake = onHandshake,
                onRejected = onRejected,
                onChannel = onChannel,
                verifierHote = verifierHote,
                verifierServeur = verifierServeur,
            ),
        )
        return client
    }

    private fun base(clientId: String, onDisconnected: (Throwable) -> Unit): Mqtt5ClientBuilder =
        MqttClient.builder().useMqttVersion5().identifier(clientId)
            .addDisconnectedListener { ctx -> onDisconnected(ctx.cause) }
}
