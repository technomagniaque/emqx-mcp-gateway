package ca.technomagniaque.agentbus.mqtt

import ca.technomagniaque.agentbus.bus.Address
import ca.technomagniaque.agentbus.bus.Addressing
import ca.technomagniaque.agentbus.bus.AgentPresence
import ca.technomagniaque.agentbus.bus.BusMessage
import ca.technomagniaque.agentbus.bus.BusProtocol
import ca.technomagniaque.agentbus.bus.CanonicalJson
import ca.technomagniaque.agentbus.bus.OrderSignature
import ca.technomagniaque.agentbus.tls.TlsHandshakeInfo
import com.hivemq.client.mqtt.MqttGlobalPublishFilter
import com.hivemq.client.mqtt.datatypes.MqttQos
import com.hivemq.client.mqtt.mqtt5.Mqtt5AsyncClient
import com.hivemq.client.mqtt.mqtt5.message.publish.Mqtt5Publish
import java.net.InetAddress
import java.security.cert.X509Certificate
import java.time.Instant
import java.util.concurrent.CompletableFuture
import java.util.concurrent.Executors
import java.util.concurrent.ScheduledFuture
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean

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

/** Accès Internet : prêt, ou indisponible avec la raison. */
sealed class InternetAvailability {
    class Ready(val access: InternetAccess) : InternetAvailability()
    class Unavailable(val reason: String) : InternetAvailability()
}

/**
 * Client du bus des agents avec HiveMQ MQTT 5 en mTLS post-quantique (`X25519MLKEM768`) et
 * résolution double pile IPv6/IPv4 ([DualStackResolver]).
 *
 * Aucune identité ni adresse n'est codée en dur : elles proviennent de la zone inscrite.
 */
class BusClient(
    private val ca: X509Certificate,
    private val identiteMachine: String,
    instance: String,
    private val listener: (BusState) -> Unit,
    private val candidates: () -> List<Endpoint>,
    private val internet: () -> InternetAvailability,
    private val log: (String) -> Unit = {},
    private val prefix: String = Addressing.DEFAULT_PREFIX,
    private val resolver: HostResolver = DualStackResolver.systemResolver(),
) {
    companion object {
        const val DESCRIPTION = "AgentBus Android (mTLS post-quantique, double pile IPv6)"
        private const val SESSION_EXPIRY_S = 24L * 3600
        private const val CONNECT_WAIT_S = DualStackResolver.MQTT_CONNECT_TIMEOUT_S
        private const val MAX_INBOX = 200
        private const val MIN_RETRY_S = 1L
        private const val MAX_RETRY_S = 60L
        private const val PRESENCE_DISCONNECT_ACK_MS = 400L
    }

    val me = Address(BusProtocol.KIND, Addressing.sanitizeSegment(identiteMachine), Addressing.sanitizeSegment(instance))
    private val clientId = "${me.host}-${me.instance}"
    private val startedAt = OrderSignature.isoUtc(Instant.now())
    private val agents = linkedMapOf<String, AgentPresence>()
    private val inbox = ArrayDeque<BusMessage>()
    private val seen = LinkedHashSet<String>()
    @Volatile private var state = BusState(address = me.toString())
    private val presenceTopic = Addressing.presenceTopic(prefix, me)
    private val inboxFilters = Addressing.inboxTopics(prefix, me)

    private val exec = Executors.newSingleThreadScheduledExecutor { r -> Thread(r, "agentbus-connexion").apply { isDaemon = true } }
    @Volatile private var current: Mqtt5AsyncClient? = null
    @Volatile private var closingClient: Mqtt5AsyncClient? = null
    @Volatile private var pendingDisconnect: CompletableFuture<Void>? = null
    @Volatile private var currentEndpoint: Endpoint? = null
    private var retry: ScheduledFuture<*>? = null
    private var retryDelayS = MIN_RETRY_S
    @Volatile private var stopped = false

    fun connect() {
        stopped = false
        exec.execute { establish() }
    }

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

    private data class ConnectedCandidate(
        val client: Mqtt5AsyncClient,
        val tlsInfo: TlsHandshakeInfo?,
    )

    private fun tryEndpoint(endpoint: Endpoint): String? {
        if (!endpoint.mutualTls) {
            return "mTLS obligatoire"
        }
        val access = when (val net = internet()) {
            is InternetAvailability.Unavailable -> return "indisponible — ${net.reason}"
            is InternetAvailability.Ready -> net.access
        }
        val result = DualStackResolver.connectHappyEyeballs<ConnectedCandidate>(
            host = endpoint.host,
            resolver = resolver,
            attemptDelayMs = DualStackResolver.RESOLUTION_DELAY_MS,
            attemptTimeoutMs = CONNECT_WAIT_S * 1_000L,
            onDiscard = { candidate -> candidate.client.disconnect() },
        ) { target, isCancelled, registerCancel ->
            tryConnectCandidate(endpoint, access, target, isCancelled, registerCancel)
        }
        return when (result) {
            is DualStackResolver.AttemptResult.Connected -> {
                if (stopped) {
                    result.value.client.disconnect()
                    return null
                }
                onConnected(result.value.client, endpoint, result.value.tlsInfo, result.address)
                null
            }
            is DualStackResolver.AttemptResult.Failed -> result.summary()
        }
    }

    private fun tryConnectCandidate(
        endpoint: Endpoint,
        access: InternetAccess,
        targetAddress: InetAddress?,
        isCancelled: () -> Boolean,
        registerCancel: (() -> Unit) -> Unit,
    ): Pair<ConnectedCandidate?, String?> {
        if (isCancelled()) return null to "annulé"
        var tlsInfo: TlsHandshakeInfo? = null
        val holder = arrayOfNulls<Mqtt5AsyncClient>(1)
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
            MqttClients.internet(
                endpoint, clientId, ca, access, onDisconnected,
                onHandshake = { info ->
                    tlsInfo = info
                    val fam = targetAddress?.let { " [${DualStackResolver.familyLabel(it)}]" } ?: ""
                    log("TLS ${info.host}:${info.port}$fam — ${info.protocol}, ${info.cipherSuite}, groupe ${info.group}, serveur ${info.peerSubject}")
                },
                onRejected = { reason -> log("TLS ${endpoint.label} : $reason") },
                targetAddress = targetAddress,
                onChannel = { ch -> registerCancel { ch.close() } },
            )
        } catch (e: Exception) {
            return null to "préparation : ${e.javaClass.simpleName}: ${e.message}"
        }
        holder[0] = client
        registerCancel { client.disconnect() }
        if (isCancelled()) {
            client.disconnect()
            return null to "annulé"
        }
        client.publishes(MqttGlobalPublishFilter.ALL) { onPublish(it) }
        val future = client.connectWith()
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
        registerCancel { future.cancel(true) }
        return try {
            future.get(CONNECT_WAIT_S, TimeUnit.SECONDS)
            if (isCancelled()) {
                client.disconnect()
                null to "annulé"
            } else {
                ConnectedCandidate(client, tlsInfo) to null
            }
        } catch (e: Exception) {
            client.disconnect()
            val cause = generateSequence<Throwable>(e) { it.cause }.last()
            null to "${cause.javaClass.simpleName}: ${cause.message}"
        }
    }

    private fun onConnected(
        client: Mqtt5AsyncClient,
        endpoint: Endpoint,
        tls: TlsHandshakeInfo?,
        targetAddress: InetAddress?,
    ) {
        current = client
        currentEndpoint = endpoint
        val family = targetAddress?.let { " (${DualStackResolver.familyLabel(it)})" } ?: ""
        val tlsText = (tls?.let { "${it.protocol}, groupe ${it.group}" } ?: "TLS") + "$family, certificat client"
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

    private fun closeCurrent(
        graceful: Boolean,
        presenceAckMs: Long = PRESENCE_DISCONNECT_ACK_MS,
        disconnectWaitMs: Long = 1_500L,
    ): Boolean {
        val c = synchronized(this) {
            val found = current ?: closingClient
            current = null
            currentEndpoint = null
            if (found != null) closingClient = found
            found
        } ?: return true

        val deadlineNs = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(disconnectWaitMs.coerceAtLeast(50L))
        if (graceful && pendingDisconnect == null && c.state.isConnected) {
            try {
                c.publishWith().topic(presenceTopic).payload(ByteArray(0))
                    .qos(MqttQos.AT_LEAST_ONCE).retain(true).send().get(presenceAckMs, TimeUnit.MILLISECONDS)
            } catch (_: Exception) {
                // LWT prend le relais
            }
        }
        val future = synchronized(this) {
            val existing = pendingDisconnect
            if (existing != null && !existing.isCompletedExceptionally) {
                existing
            } else {
                val started = c.disconnect()
                pendingDisconnect = started
                started
            }
        }
        val remainingMs = TimeUnit.NANOSECONDS.toMillis(deadlineNs - System.nanoTime()).coerceAtLeast(1L)
        return try {
            future.get(remainingMs, TimeUnit.MILLISECONDS)
            synchronized(this) {
                closingClient = null
                pendingDisconnect = null
            }
            true
        } catch (_: Exception) {
            false
        }
    }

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

    fun send(to: String, text: String, thread: String? = null, replyTo: String? = null) {
        val c = current ?: return update { it.copy(lastError = "envoi impossible : pas connecté") }
        val (target, payload) = BusProtocol.buildMessage(me, to, text, thread, replyTo)
        c.publishWith()
            .topic(Addressing.messageTopic(prefix, target, me.host))
            .payload(CanonicalJson.compact(payload).toByteArray(Charsets.UTF_8))
            .qos(MqttQos.AT_LEAST_ONCE)
            .messageExpiryInterval(BusProtocol.MESSAGE_EXPIRY_SEC)
            .send()
            .whenComplete { _, err ->
                if (err != null) update { it.copy(lastError = "envoi : ${err.message}") }
            }
    }

    val address: Address get() = me

    fun sendSignedOrder(payload: Map<String, Any?>, onDone: (String?) -> Unit) {
        val c = current ?: return onDone("envoi impossible : pas connecté")
        val target = Addressing.parseAddress(payload["to"] as String)
        c.publishWith()
            .topic(Addressing.messageTopic(prefix, target, me.host))
            .payload(CanonicalJson.compact(payload).toByteArray(Charsets.UTF_8))
            .qos(MqttQos.AT_LEAST_ONCE)
            .messageExpiryInterval(OrderSignature.DUREE_VALIDITE_S)
            .send()
            .whenComplete { _, err ->
                if (err != null) update { it.copy(lastError = "ordre : ${err.message}") }
                onDone(err?.message)
            }
    }

    internal fun attacherClientPourTest(client: Mqtt5AsyncClient) {
        current = client
        state = state.copy(connection = "connecté")
    }

    fun disconnect() {
        stopped = true
        retry?.cancel(false)
        if (!exec.isShutdown) {
            exec.execute {
                if (closeCurrent(graceful = true)) {
                    update { BusState() }
                }
            }
            exec.shutdown()
        }
    }

    /**
     * Arrête la reconnexion, envoie la présence vide dans un délai court (<< [timeoutMs]),
     * attend la complétion réelle de `c.disconnect()`, et ne passe l'état à `"déconnecté"`
     * que si l'arrêt est réellement confirmé (A32b, A32c). Conserve le client tant que sa
     * fermeture n'est pas prouvée pour permettre un nouvel essai (A32a).
     */
    fun disconnectAndWait(timeoutMs: Long = 3_000L): Boolean {
        val budgetMs = timeoutMs.coerceAtLeast(100L)
        val presenceMs = (budgetMs / 5).coerceIn(40L, PRESENCE_DISCONNECT_ACK_MS)
        stopped = true
        retry?.cancel(false)
        if (!exec.isShutdown) {
            exec.shutdown()
        }
        val deadlineNs = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(budgetMs)
        val okRef = AtomicBoolean(false)
        val worker = Thread({
            val restant = TimeUnit.NANOSECONDS.toMillis(deadlineNs - System.nanoTime()).coerceAtLeast(50L)
            val ok = closeCurrent(
                graceful = true,
                presenceAckMs = presenceMs,
                disconnectWaitMs = restant,
            )
            okRef.set(ok)
            if (ok) {
                update { BusState() }
            } else {
                update { it.copy(lastError = "déconnexion MQTT non confirmée dans le délai (${budgetMs} ms)") }
            }
        }, "agentbus-client-close")
        worker.isDaemon = true
        worker.start()
        worker.join(budgetMs)
        return !worker.isAlive && okRef.get()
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
