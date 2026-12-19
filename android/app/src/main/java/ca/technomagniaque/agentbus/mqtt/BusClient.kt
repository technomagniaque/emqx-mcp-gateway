package ca.technomagniaque.agentbus.mqtt

import ca.technomagniaque.agentbus.bus.Address
import ca.technomagniaque.agentbus.bus.Addressing
import ca.technomagniaque.agentbus.bus.AgentPresence
import ca.technomagniaque.agentbus.bus.BusMessage
import ca.technomagniaque.agentbus.bus.BusProtocol
import ca.technomagniaque.agentbus.bus.CanonicalJson
import ca.technomagniaque.agentbus.bus.EtienneOrder
import ca.technomagniaque.agentbus.bus.OrderSignature
import ca.technomagniaque.agentbus.crypto.KeyAliases
import ca.technomagniaque.agentbus.tls.TlsHandshakeInfo
import com.hivemq.client.mqtt.MqttGlobalPublishFilter
import com.hivemq.client.mqtt.datatypes.MqttQos
import com.hivemq.client.mqtt.mqtt5.Mqtt5AsyncClient
import com.hivemq.client.mqtt.mqtt5.message.publish.Mqtt5Publish
import java.security.cert.X509Certificate
import java.time.Instant
import java.util.concurrent.Executors
import java.util.concurrent.ScheduledFuture
import java.util.concurrent.TimeUnit
import javax.net.ssl.HostnameVerifier

/** État observable de la connexion au bus. */
data class BusState(
    val connection: String = "déconnecté",
    val address: String = "",
    val endpoint: String = "",
    val tls: String = "",
    val agents: List<AgentPresence> = emptyList(),
    val inbox: List<BusMessage> = emptyList(),
    val lastError: String? = null,
)

/** Accès Internet : prêt, ou indisponible avec la raison (certificat non importé, mot de passe absent…). */
sealed class InternetAvailability {
    class Ready(val access: InternetAccess) : InternetAvailability()
    class Unavailable(val reason: String) : InternetAvailability()
}

/**
 * Client du bus des agents (protocole de `agent-bus/src/mqtt_agent_bus/hub.py`) avec HiveMQ MQTT 5.
 *
 * Bascule automatique ([EndpointSelector]) : on essaie les points d'accès dans l'ordre (à la maison :
 * `192.168.0.20:8885` en TLS Conscrypt, accepté seulement si le certificat d'EMQX est vérifié par
 * `homelab-ca` ; sinon `hfd092be1bq.sn.mynetname.net:8883` en mTLS post-quantique). Un client HiveMQ par
 * tentative ; même identifiant MQTT et session persistante (24 h, `cleanStart=false`) : le broker garde le
 * courrier QoS 1 d'une coupure ou d'un changement de point d'accès. Reconnexion gérée ici (délai 1 s → 60 s),
 * sans la reconnexion automatique de HiveMQ (elle ne permet pas de changer de pile TLS).
 */
class BusClient(
    private val ca: X509Certificate,
    instance: String,
    private val listener: (BusState) -> Unit,
    private val candidates: () -> List<Endpoint>,
    private val internet: () -> InternetAvailability,
    private val lanHostnameVerifier: HostnameVerifier,
    private val log: (String) -> Unit = {},
    private val prefix: String = Addressing.DEFAULT_PREFIX,
) {
    companion object {
        const val DESCRIPTION = "Pixel 11 Pro — application AgentBus (phase 2, LAN 8885 / Internet 8883 mTLS post-quantique)"
        private const val SESSION_EXPIRY_S = 24L * 3600
        private const val CONNECT_WAIT_S = 20L
        private const val MAX_INBOX = 200
        private const val MIN_RETRY_S = 1L
        private const val MAX_RETRY_S = 60L
    }

    val me = Address(BusProtocol.KIND, BusProtocol.HOST, Addressing.sanitizeSegment(instance))
    private val clientId = "agent-${me.host}-${me.instance}"
    private val startedAt = OrderSignature.isoUtc(Instant.now())
    private val agents = linkedMapOf<String, AgentPresence>()
    private val inbox = ArrayDeque<BusMessage>()
    private val seen = LinkedHashSet<String>()
    @Volatile private var state = BusState(address = me.toString())
    private val presenceTopic = Addressing.presenceTopic(prefix, me)
    private val inboxFilters = Addressing.inboxTopics(prefix, me)

    /** Toute la logique de connexion tourne sur ce fil unique. */
    private val exec = Executors.newSingleThreadScheduledExecutor { r -> Thread(r, "agentbus-connexion").apply { isDaemon = true } }
    @Volatile private var current: Mqtt5AsyncClient? = null
    @Volatile private var currentEndpoint: Endpoint? = null
    private var retry: ScheduledFuture<*>? = null
    private var retryDelayS = MIN_RETRY_S
    @Volatile private var stopped = false

    fun connect() {
        stopped = false
        exec.execute { establish() }
    }

    /** À appeler quand le réseau par défaut change : on revient au meilleur point d'accès. */
    fun onNetworkChanged() {
        exec.execute {
            if (stopped) return@execute
            val best = candidates().firstOrNull()
            if (current != null && best == currentEndpoint) return@execute
            log("réseau changé : nouvelle sélection (actuel ${currentEndpoint?.label ?: "aucun"}, meilleur ${best?.label ?: "aucun"})")
            closeCurrent(graceful = true)
            retryDelayS = MIN_RETRY_S
            establish()
        }
    }

    /** Essaie chaque point d'accès dans l'ordre ; sinon nouvel essai plus tard. Sur le fil [exec]. */
    private fun establish() {
        retry?.cancel(false)
        retry = null
        if (stopped || current != null) return
        val list = candidates()
        if (list.isEmpty()) {
            update { it.copy(connection = "pas de réseau", endpoint = "") }
            return scheduleRetry()
        }
        val errors = mutableListOf<String>()
        for (endpoint in list) {
            update { it.copy(connection = "connexion… (${endpoint.label})", endpoint = endpoint.label) }
            val result = tryEndpoint(endpoint)
            if (result == null) {
                retryDelayS = MIN_RETRY_S
                return
            }
            errors += "${endpoint.label} : $result"
            log("échec ${endpoint.label} : $result")
        }
        update { it.copy(connection = "échec de connexion", endpoint = "", lastError = errors.joinToString(" ; ")) }
        scheduleRetry()
    }

    /** Renvoie `null` si connecté, sinon la raison de l'échec. */
    private fun tryEndpoint(endpoint: Endpoint): String? {
        var tlsInfo: TlsHandshakeInfo? = null
        val holder = arrayOfNulls<Mqtt5AsyncClient>(1)
        // Coupure d'une connexion établie : nouvelle sélection (le réseau a peut-être changé).
        // HiveMQ appelle aussi ce rappel après un échec de connexion : ignoré si ce n'est pas le client actif.
        val onDisconnected: (Throwable) -> Unit = { cause ->
            exec.execute {
                val mine = holder[0]
                if (mine == null || current !== mine) return@execute
                current = null
                currentEndpoint = null
                log("coupure ${endpoint.label} : ${cause.message}")
                if (!stopped) {
                    update { it.copy(connection = "reconnexion…", tls = "", lastError = cause.message) }
                    scheduleRetry()
                }
            }
        }
        val client = try {
            if (endpoint.mutualTls) {
                when (val net = internet()) {
                    is InternetAvailability.Unavailable -> return "indisponible — ${net.reason}"
                    is InternetAvailability.Ready ->
                        MqttClients.internet(endpoint, clientId, ca, net.access, onDisconnected,
                            onHandshake = { info ->
                                tlsInfo = info
                                log("TLS ${info.host}:${info.port} — ${info.protocol}, ${info.cipherSuite}, groupe ${info.group}, serveur ${info.peerSubject}")
                            },
                            onRejected = { reason -> log("TLS ${endpoint.label} : $reason") })
                }
            } else {
                MqttClients.lan(endpoint, clientId, ca, lanHostnameVerifier, onDisconnected)
            }
        } catch (e: Exception) {
            return "préparation : ${e.javaClass.simpleName}: ${e.message}"
        }
        holder[0] = client
        client.publishes(MqttGlobalPublishFilter.ALL) { onPublish(it) }
        return try {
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
                .get(CONNECT_WAIT_S, TimeUnit.SECONDS)
            onConnected(client, endpoint, tlsInfo)
            null
        } catch (e: Exception) {
            client.disconnect()
            val cause = generateSequence<Throwable>(e) { it.cause }.last()
            "${cause.javaClass.simpleName}: ${cause.message}"
        }
    }

    private fun onConnected(client: Mqtt5AsyncClient, endpoint: Endpoint, tls: TlsHandshakeInfo?) {
        current = client
        currentEndpoint = endpoint
        val tlsText = tls?.let { "${it.protocol}, groupe ${it.group}" } ?: "TLS serveur (Conscrypt)"
        update { it.copy(connection = "connecté", endpoint = endpoint.label, tls = tlsText, lastError = null) }
        (inboxFilters + Addressing.presenceFilter(prefix)).forEach { f ->
            client.subscribeWith().topicFilter(f).qos(MqttQos.AT_LEAST_ONCE).send()
        }
        publishPresence("en ligne")
    }

    private fun scheduleRetry() {
        if (stopped) return
        val delay = retryDelayS
        retryDelayS = (retryDelayS * 2).coerceAtMost(MAX_RETRY_S)
        retry = exec.schedule({ establish() }, delay, TimeUnit.SECONDS)
    }

    private fun closeCurrent(graceful: Boolean) {
        val c = current ?: return
        current = null
        currentEndpoint = null
        if (graceful && c.state.isConnected) {
            try {
                c.publishWith().topic(presenceTopic).payload(ByteArray(0))
                    .qos(MqttQos.AT_LEAST_ONCE).retain(true).send().get(3, TimeUnit.SECONDS)
            } catch (_: Exception) {
                // la LWT (présence vide) prend le relais
            }
        }
        c.disconnect()
    }

    /** Compte MQTT du dernier niveau des topics d'envoi (ACL d'EMQX) : `anonymous` sur 8885. */
    private fun account(): String =
        if (currentEndpoint?.mutualTls == true) KeyAliases.BUS_ACCOUNT
        else BusProtocol.ACCOUNT_ANONYMOUS

    fun publishPresence(status: String) {
        val c = current ?: return
        val payload = CanonicalJson.compact(BusProtocol.buildPresence(me, status, DESCRIPTION, startedAt))
        c.publishWith()
            .topic(presenceTopic)
            .payload(payload.toByteArray(Charsets.UTF_8))
            .qos(MqttQos.AT_LEAST_ONCE)
            .retain(true)
            .messageExpiryInterval(BusProtocol.PRESENCE_EXPIRY_SEC)
            .send()
    }

    /** Envoie un message texte (non signé : un message du Pixel reste une donnée sur le bus). */
    fun send(to: String, text: String, thread: String? = null, replyTo: String? = null) {
        val c = current ?: return update { it.copy(lastError = "envoi impossible : pas connecté") }
        val (target, payload) = BusProtocol.buildMessage(me, to, text, thread, replyTo)
        c.publishWith()
            .topic(Addressing.messageTopic(prefix, target, account()))
            .payload(CanonicalJson.compact(payload).toByteArray(Charsets.UTF_8))
            .qos(MqttQos.AT_LEAST_ONCE)
            .messageExpiryInterval(BusProtocol.MESSAGE_EXPIRY_SEC)
            .send()
            .whenComplete { _, err ->
                if (err != null) update { it.copy(lastError = "envoi : ${err.message}") }
            }
    }

    /** Adresse de cette instance (`agent@pixel11pro/<instance>`), pour construire un ordre signé. */
    val address: Address get() = me

    /**
     * Publie un ordre d'Étienne déjà signé ([EtienneOrder.build]) vers le coordinateur.
     * [onDone] reçoit `null` en cas de succès, sinon le message d'erreur.
     */
    fun sendSignedOrder(payload: Map<String, Any?>, onDone: (String?) -> Unit) {
        val c = current ?: return onDone("envoi impossible : pas connecté")
        val target = EtienneOrder.checkDestination(payload["to"] as String)
        c.publishWith()
            .topic(Addressing.messageTopic(prefix, target, account()))
            .payload(CanonicalJson.compact(payload).toByteArray(Charsets.UTF_8))
            .qos(MqttQos.AT_LEAST_ONCE)
            .messageExpiryInterval(OrderSignature.DUREE_VALIDITE_S)
            .send()
            .whenComplete { _, err ->
                if (err != null) update { it.copy(lastError = "ordre : ${err.message}") }
                onDone(err?.message)
            }
    }

    fun disconnect() {
        stopped = true
        exec.execute {
            retry?.cancel(false)
            closeCurrent(graceful = true)
            update { it.copy(connection = "déconnecté", endpoint = "", tls = "") }
        }
        exec.shutdown()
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
