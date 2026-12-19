package ca.technomagniaque.agentbus.mqtt

import ca.technomagniaque.agentbus.crypto.KeyAliases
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
import java.security.Provider
import java.security.cert.X509Certificate
import java.util.concurrent.TimeUnit
import javax.net.ssl.HostnameVerifier
import javax.net.ssl.TrustManagerFactory

/**
 * Ce qu'il faut pour 8883 : l'identité TLS (clé `agent-pixel11pro-tls` du Keystore + chaîne
 * homelab-ca), le fournisseur qui sait signer avec la clé opaque (Android Keystore) et, pour la
 * transition E4 seulement, le mot de passe facultatif du compte EMQX (si absent ou vide, connexion
 * par certificat client seul, sans `simpleAuth`).
 */
class InternetAccess(
    val identity: ClientIdentity,
    val password: ByteArray? = null,
    val alternateSigner: Provider?,
    val username: String = KeyAliases.BUS_ACCOUNT,
) {
    /** Vrai uniquement si un mot de passe non vide est fourni (mode transition). */
    val utiliserSimpleAuth: Boolean get() = password != null && password.isNotEmpty()
}

/** Construction d'un client HiveMQ pour un [Endpoint] (un client par tentative de connexion). */
object MqttClients {

    private const val SOCKET_TIMEOUT_S = 5L
    private const val MQTT_TIMEOUT_S = 10L

    /** Ne fait confiance qu'à `homelab-ca`, avec le fournisseur JSSE par défaut (Conscrypt sur Android). */
    fun trustOnly(ca: X509Certificate): TrustManagerFactory {
        val ks = KeyStore.getInstance(KeyStore.getDefaultType()).apply {
            load(null, null)
            setCertificateEntry("homelab-ca", ca)
        }
        return TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm()).apply { init(ks) }
    }

    /**
     * LAN `192.168.0.20:8885` : TLS serveur vérifié par `homelab-ca`, pile par défaut (Conscrypt),
     * sans compte ni certificat client (inchangé depuis la phase 1).
     */
    fun lan(
        endpoint: Endpoint,
        clientId: String,
        ca: X509Certificate,
        hostnameVerifier: HostnameVerifier,
        onDisconnected: (Throwable) -> Unit = {},
    ): Mqtt5AsyncClient =
        base(clientId, onDisconnected)
            .transportConfig()
                .serverHost(endpoint.host)
                .serverPort(endpoint.port)
                .sslConfig()
                    .trustManagerFactory(trustOnly(ca))
                    .hostnameVerifier(hostnameVerifier)
                    .protocols(listOf("TLSv1.3", "TLSv1.2"))
                    .applySslConfig()
                .socketConnectTimeout(SOCKET_TIMEOUT_S, TimeUnit.SECONDS)
                .mqttConnectTimeout(MQTT_TIMEOUT_S, TimeUnit.SECONDS)
                .applyTransportConfig()
            .buildAsync()

    /**
     * Point d'accès mTLS **post-quantique** (Bouncy Castle, `X25519MLKEM768` seul) injecté dans HiveMQ,
     * compte EMQX `agent-pixel11pro`. Utilisé sur **tous** les réseaux (E1).
     *
     * Si [targetAddress] est fourni (résolution double pile E2), HiveMQ ouvre la socket vers ces octets
     * IPv6 ou IPv4 tout en conservant `endpoint.host` pour le SNI et la vérification HTTPS du certificat.
     *
     * La configuration TLS « HiveMQ » ci-dessous ne sert que de garde-fou : le contexte réellement utilisé
     * est celui injecté ; si HiveMQ en recréait un, [PostQuantumTls.CONFIRMED_SESSION_VERIFIER] refuserait
     * la session avant l'envoi de CONNECT.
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
    ): Mqtt5AsyncClient {
        val provider = PostQuantumTls.jsseProvider(access.alternateSigner)
        val keyManager = ClientIdentityKeyManager(access.identity, ca.subjectX500Principal)
        val ssl = PostQuantumTls.sslContext(ca, keyManager, provider)
        val transport = base(clientId, onDisconnected).transportConfig()
        val addressed = if (targetAddress != null) {
            transport.serverAddress(DualStackResolver.targetSocketAddress(endpoint, targetAddress))
        } else {
            transport.serverHost(endpoint.host).serverPort(endpoint.port)
        }
        val builder = addressed
                .sslConfig()
                    .trustManagerFactory(trustOnly(ca))
                    .hostnameVerifier(PostQuantumTls.CONFIRMED_SESSION_VERIFIER)
                    .protocols(listOf(PostQuantumTls.PROTOCOL))
                    .applySslConfig()
                .socketConnectTimeout(DualStackResolver.SOCKET_CONNECT_TIMEOUT_S, TimeUnit.SECONDS)
                .mqttConnectTimeout(DualStackResolver.MQTT_CONNECT_TIMEOUT_S, TimeUnit.SECONDS)
                .applyTransportConfig()
        val client = (if (access.utiliserSimpleAuth) {
            builder.simpleAuth()
                .username(access.username)
                .password(access.password!!)
                .applySimpleAuth()
        } else {
            builder
        }).buildAsync()
        HiveMqTls.inject(client, PostQuantumTls.nettyContext(ssl, onHandshake, onRejected, onChannel))
        return client
    }

    private fun base(clientId: String, onDisconnected: (Throwable) -> Unit): Mqtt5ClientBuilder =
        MqttClient.builder().useMqttVersion5().identifier(clientId)
            .addDisconnectedListener { ctx -> onDisconnected(ctx.cause) }
}
