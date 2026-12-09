package ca.technomagniaque.agentbus.mqtt

import ca.technomagniaque.agentbus.bus.Address
import ca.technomagniaque.agentbus.bus.Addressing
import ca.technomagniaque.agentbus.bus.AgentPresence
import ca.technomagniaque.agentbus.bus.BusMessage
import ca.technomagniaque.agentbus.bus.BusProtocol
import ca.technomagniaque.agentbus.bus.CanonicalJson
import ca.technomagniaque.agentbus.bus.OrderSignature
import com.hivemq.client.mqtt.MqttClient
import com.hivemq.client.mqtt.datatypes.MqttQos
import com.hivemq.client.mqtt.mqtt5.Mqtt5AsyncClient
import com.hivemq.client.mqtt.mqtt5.message.publish.Mqtt5Publish
import java.io.InputStream
import java.security.KeyStore
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.time.Instant
import java.util.concurrent.TimeUnit
import javax.net.ssl.HttpsURLConnection
import javax.net.ssl.TrustManagerFactory

/** État observable de la connexion au bus. */
data class BusState(
    val connection: String = "déconnecté",
    val address: String = "",
    val agents: List<AgentPresence> = emptyList(),
    val inbox: List<BusMessage> = emptyList(),
    val lastError: String? = null,
)

/**
 * Client du bus des agents (protocole de `agent-bus/src/mqtt_agent_bus/hub.py`) avec HiveMQ MQTT 5.
 *
 * Phase 1 : LAN `192.168.0.20:8885`, TLS serveur vérifié par `homelab-ca` seule (pas l'AC du
 * système), nom d'hôte vérifié (le certificat d'EMQX porte l'IP), sans compte ni certificat client.
 * Session persistante (24 h) : le broker garde le courrier QoS 1 arrivé pendant une coupure.
 */
class BusClient(
    caCertificate: InputStream,
    private val instance: String,
    private val listener: (BusState) -> Unit,
    private val host: String = DEFAULT_HOST,
    private val port: Int = DEFAULT_PORT,
    private val prefix: String = Addressing.DEFAULT_PREFIX,
) {
    companion object {
        const val DEFAULT_HOST = "192.168.0.20"
        const val DEFAULT_PORT = 8885
        const val DESCRIPTION = "Pixel 11 Pro — application AgentBus (phase 1, LAN)"
        private const val SESSION_EXPIRY_S = 24L * 3600
        private const val MAX_INBOX = 200
    }

    val me = Address(BusProtocol.KIND, BusProtocol.HOST, Addressing.sanitizeSegment(instance))
    private val startedAt = OrderSignature.isoUtc(Instant.now())
    private val agents = linkedMapOf<String, AgentPresence>()
    private val inbox = ArrayDeque<BusMessage>()
    private val seen = LinkedHashSet<String>()
    @Volatile private var state = BusState(address = me.toString())
    private val presenceTopic = Addressing.presenceTopic(prefix, me)
    private val inboxFilters = Addressing.inboxTopics(prefix, me)

    private val client: Mqtt5AsyncClient = MqttClient.builder()
        .useMqttVersion5()
        .identifier("agent-${me.host}-${me.instance}")
        .serverHost(host)
        .serverPort(port)
        .sslConfig()
            .trustManagerFactory(trustOnly(caCertificate))
            .hostnameVerifier(HttpsURLConnection.getDefaultHostnameVerifier())
            .protocols(listOf("TLSv1.3", "TLSv1.2"))
            .applySslConfig()
        .automaticReconnect()
            .initialDelay(1, TimeUnit.SECONDS)
            .maxDelay(60, TimeUnit.SECONDS)
            .applyAutomaticReconnect()
        .addConnectedListener { onConnected() }
        .addDisconnectedListener { ctx ->
            update { it.copy(connection = "reconnexion…", lastError = ctx.cause.message) }
        }
        .buildAsync()

    /** Ne fait confiance qu'à `homelab-ca` (embarquée dans `res/raw/homelab_ca.crt`). */
    private fun trustOnly(ca: InputStream): TrustManagerFactory {
        val cert = ca.use { CertificateFactory.getInstance("X.509").generateCertificate(it) as X509Certificate }
        val ks = KeyStore.getInstance(KeyStore.getDefaultType()).apply {
            load(null, null)
            setCertificateEntry("homelab-ca", cert)
        }
        return TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm()).apply { init(ks) }
    }

    fun connect() {
        update { it.copy(connection = "connexion…") }
        client.toAsync().publishes(com.hivemq.client.mqtt.MqttGlobalPublishFilter.ALL) { onPublish(it) }
        client.connectWith()
            .cleanStart(false)
            .sessionExpiryInterval(SESSION_EXPIRY_S)
            .keepAlive(30)
            .willPublish()
                .topic(presenceTopic)
                .payload(ByteArray(0))
                .qos(MqttQos.AT_LEAST_ONCE)
                .retain(true)
                .applyWillPublish()
            .send()
            .whenComplete { _, err ->
                if (err != null) update { it.copy(connection = "échec de connexion", lastError = err.message) }
            }
    }

    private fun onConnected() {
        update { it.copy(connection = "connecté", lastError = null) }
        val subs = (inboxFilters + Addressing.presenceFilter(prefix))
        subs.forEach { f ->
            client.subscribeWith().topicFilter(f).qos(MqttQos.AT_LEAST_ONCE).send()
        }
        publishPresence("en ligne")
    }

    fun publishPresence(status: String) {
        val payload = CanonicalJson.compact(BusProtocol.buildPresence(me, status, DESCRIPTION, startedAt))
        client.publishWith()
            .topic(presenceTopic)
            .payload(payload.toByteArray(Charsets.UTF_8))
            .qos(MqttQos.AT_LEAST_ONCE)
            .retain(true)
            .messageExpiryInterval(BusProtocol.PRESENCE_EXPIRY_SEC)
            .send()
    }

    /** Envoie un message texte (non signé en phase 1 : le Pixel n'a pas encore de certificat). */
    fun send(to: String, text: String, thread: String? = null, replyTo: String? = null) {
        val (target, payload) = BusProtocol.buildMessage(me, to, text, thread, replyTo)
        client.publishWith()
            .topic(Addressing.messageTopic(prefix, target, BusProtocol.ACCOUNT_ANONYMOUS))
            .payload(CanonicalJson.compact(payload).toByteArray(Charsets.UTF_8))
            .qos(MqttQos.AT_LEAST_ONCE)
            .messageExpiryInterval(BusProtocol.MESSAGE_EXPIRY_SEC)
            .send()
            .whenComplete { _, err ->
                if (err != null) update { it.copy(lastError = "envoi : ${err.message}") }
            }
    }

    fun disconnect() {
        if (client.state.isConnected) {
            client.publishWith().topic(presenceTopic).payload(ByteArray(0))
                .qos(MqttQos.AT_LEAST_ONCE).retain(true).send()
                .whenComplete { _, _ -> client.disconnect() }
        }
        update { it.copy(connection = "déconnecté") }
    }

    private fun onPublish(p: Mqtt5Publish) {
        val topic = p.topic.toString()
        val bytes = p.payloadAsBytes
        if (topic.startsWith("$prefix/presence/")) {
            val key = topic.removePrefix("$prefix/presence/")
            val presence = BusProtocol.parsePresence(bytes)
            synchronized(agents) { if (presence == null) agents.remove(key) else agents[key] = presence }
            update { it.copy(agents = synchronized(agents) { agents.values.sortedBy { a -> a.address } }) }
            return
        }
        if (inboxFilters.none { Addressing.topicMatches(it, topic) }) return
        val msg = BusProtocol.parseIncoming(me, topic, bytes) ?: return
        synchronized(inbox) {
            if (!seen.add(msg.id)) return
            if (seen.size > 2000) seen.remove(seen.first())
            inbox.addFirst(msg)
            while (inbox.size > MAX_INBOX) inbox.removeLast()
        }
        update { it.copy(inbox = synchronized(inbox) { inbox.toList() }) }
    }

    @Synchronized
    private fun update(f: (BusState) -> BusState) {
        state = f(state)
        listener(state)
    }
}
