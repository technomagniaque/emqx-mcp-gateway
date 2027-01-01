package ca.technomagniaque.agentbus.mqtt

import ca.technomagniaque.agentbus.bus.Address
import ca.technomagniaque.agentbus.bus.Addressing
import ca.technomagniaque.agentbus.bus.AgentPresence
import ca.technomagniaque.agentbus.bus.BusMessage
import ca.technomagniaque.agentbus.bus.BusProtocol
import ca.technomagniaque.agentbus.bus.CanonicalJson
import ca.technomagniaque.agentbus.bus.OrderSignature
import ca.technomagniaque.agentbus.federation.AvisRefusPasserelle
import ca.technomagniaque.agentbus.federation.BoiteEtAntiRejeu
import ca.technomagniaque.agentbus.federation.ConfianceLocale
import ca.technomagniaque.agentbus.federation.EnveloppeMessage
import ca.technomagniaque.agentbus.federation.ErreurFederationProtocole
import ca.technomagniaque.agentbus.federation.LectureStricteProtocole
import ca.technomagniaque.agentbus.federation.MaZone
import ca.technomagniaque.agentbus.federation.MagasinRevocations
import ca.technomagniaque.agentbus.federation.MessageEnAttenteStocke
import ca.technomagniaque.agentbus.federation.PaireRevocationPanne
import ca.technomagniaque.agentbus.federation.RegistreAntiRejeu
import ca.technomagniaque.agentbus.federation.RegistreMessagesAttente
import ca.technomagniaque.agentbus.federation.RegistreOrdresIncertains
import ca.technomagniaque.agentbus.federation.RegistreOrdresSuivis
import ca.technomagniaque.agentbus.federation.RelaisPanne
import ca.technomagniaque.agentbus.federation.Revocations
import ca.technomagniaque.agentbus.tls.TlsHandshakeInfo
import com.hivemq.client.mqtt.MqttClientState
import com.hivemq.client.mqtt.MqttGlobalPublishFilter
import com.hivemq.client.mqtt.datatypes.MqttQos
import com.hivemq.client.mqtt.mqtt5.Mqtt5AsyncClient
import com.hivemq.client.mqtt.mqtt5.message.publish.Mqtt5Publish
import com.hivemq.client.mqtt.mqtt5.message.publish.Mqtt5PublishResult
import java.net.InetAddress
import java.security.Signature
import java.security.cert.X509Certificate
import java.time.Clock
import java.time.Instant
import java.util.concurrent.CompletableFuture
import java.util.concurrent.Executors
import java.util.concurrent.ScheduledFuture
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicReference

/** État de la clé matérielle d'ordres vis-à-vis de l'accord d'un administrateur (A89). */
enum class StatutCleOrdresTelephone(val libelleUi: String) {
    PAS_ENCORE_ESSAYEE("pas encore essayée"),
    EN_ATTENTE_ACCORD("en attente de l'accord d'un administrateur"),
    ACCEPTEE("acceptée"),
}

/** Ce que le téléphone sait de la liste des agents en ligne : vide, pas encore reçue et non permise sont trois cas (A132). */
enum class StatutListeAgents { NON_RECUE, RECUE, NON_PERMISE }

/** Ordre parti sur le réseau sans confirmation de remise (attente de `pris`, avis ou expiration). */
data class OrdreEnIncertitude(
    val id: String,
    val expireA: Instant,
)

/** Ordre en file d'attente de remise : bloque toute nouvelle signature (avec ou sans avis reçu, A115/A129). */
data class OrdreEnAttente(
    val id: String,
    val expireA: Instant,
    val codeAvis: String? = null,
)

/** État observable de la connexion au bus. */
data class BusState(
    val connection: String = "déconnecté",
    val address: String = "",
    val endpoint: String = "",
    val tls: String = "",
    val agents: List<AgentPresence> = emptyList(),
    val inbox: List<BusMessage> = emptyList(),
    val lastError: String? = null,
    val dernierAvisRefus: AvisRefusPasserelle? = null,
    val derniereRevocation: String? = null,
    val revocationSilencieuse: Boolean = false,
    val statutCleOrdres: StatutCleOrdresTelephone = StatutCleOrdresTelephone.PAS_ENCORE_ESSAYEE,
    val messagesEnAttenteIds: List<String> = emptyList(),
    val ordresNonConfirmes: List<OrdreEnIncertitude> = emptyList(),
    val ordresEnAttente: List<OrdreEnAttente> = emptyList(),
    val ordresAbandonnesIds: Set<String> = emptySet(),
    val avertissementStockage: String? = null,
    val revocationsAbimees: Boolean = false,
    val statutListeAgents: StatutListeAgents = StatutListeAgents.NON_RECUE,
) {
    fun aOrdreNonConfirme(now: Instant = Instant.now()): Boolean =
        ordresNonConfirmes.any { it.expireA.isAfter(now) }

    fun ordreEnAttenteActif(now: Instant = Instant.now()): OrdreEnAttente? =
        ordresEnAttente.firstOrNull { it.expireA.isAfter(now) }
}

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
    private val zone: MaZone? = null,
    private val signataireTls: (() -> Pair<X509Certificate, Signature>?)? = null,
    private val antiRejeu: RegistreAntiRejeu? = null,
    private val confiance: ConfianceLocale? = zone?.confianceLocale(),
    private val magasinRevocations: MagasinRevocations? = null,
    private val boitePersistante: BoiteEtAntiRejeu? = null,
    private val clock: Clock = Clock.systemUTC(),
    private val registreOrdresIncertains: RegistreOrdresIncertains? = null,
    private val registreOrdresSuivis: RegistreOrdresSuivis? = null,
    private val registreMessagesAttente: RegistreMessagesAttente? = null,
) {
    companion object {
        const val DESCRIPTION = "AgentBus Android (mTLS post-quantique, double pile IPv6)"
        private const val SESSION_EXPIRY_S = 24L * 3600
        private const val CONNECT_WAIT_S = DualStackResolver.MQTT_CONNECT_TIMEOUT_S
        private const val MAX_INBOX = 200
        private const val MAX_RECENT_SENT = 500
        private const val MIN_RETRY_S = 1L
        private const val MAX_RETRY_S = 60L
        private const val STORAGE_RETRY_MIN_S = 5L
        private const val STORAGE_RETRY_MAX_S = 300L
        private const val PRESENCE_DISCONNECT_ACK_MS = 400L
        private const val RENVOI_INITIAL_S = 60L
        private const val RENVOI_MAX_S = 240L
        private const val MAX_MESSAGES_ATTENTE = 200
    }

    private class MessageEnAttente(
        val id: String,
        val topic: String,
        val payload: ByteArray,
        val expireA: Instant,
        var delaiSec: Long = RENVOI_INITIAL_S,
        var prochainEssai: Instant = Instant.now().plusSeconds(RENVOI_INITIAL_S),
        var estOrdre: Boolean = false,
        var avisPassagerCode: String? = null,
    )

    private class EnvoiOrdreEnVol(
        val client: Mqtt5AsyncClient,
        val id: String,
        val expireA: Instant,
        private val callback: (String?) -> Unit,
    ) {
        private val appele = AtomicBoolean(false)
        fun notifierUneFois(message: String?) {
            if (appele.compareAndSet(false, true)) {
                callback(message)
            }
        }
    }

    val me = Address(BusProtocol.KIND, Addressing.sanitizeSegment(identiteMachine), Addressing.sanitizeSegment(instance))
    private val clientId = "${me.host}-${me.instance}"
    private val startedAt = OrderSignature.isoUtc(Instant.now())
    private val agents = linkedMapOf<String, AgentPresence>()
    private val inbox = ArrayDeque<BusMessage>()
    private val seen = LinkedHashSet<String>()
    private val recentSentIds = ArrayDeque<String>()
    private val ordresEnvoyesIds = ArrayDeque<String>()
    private val ordresRefusesDefinitivementIds = ArrayDeque<String>()
    private val ordresAbandonnesIds = ArrayDeque<String>()
    private val messagesEnAttente = linkedMapOf<String, MessageEnAttente>()
    private val avisPassagersOrdresRecus = linkedMapOf<String, String>()
    private val ordresIncertains = linkedMapOf<String, OrdreEnIncertitude>()
    private val ordresEnVol = mutableListOf<EnvoiOrdreEnVol>()
    private val registreOrdresIncertainsEffectif: RegistreOrdresIncertains? =
        registreOrdresIncertains ?: boitePersistante?.fichierOrdresIncertainsVoisin()?.let { RegistreOrdresIncertains(it) }
    private val registreOrdresSuivisEffectif: RegistreOrdresSuivis? =
        registreOrdresSuivis ?: boitePersistante?.fichierOrdresSuivisVoisin()?.let { RegistreOrdresSuivis(it) }
    private val registreMessagesAttenteEffectif: RegistreMessagesAttente? =
        registreMessagesAttente ?: boitePersistante?.fichierMessagesAttenteVoisin()?.let { RegistreMessagesAttente(it) }
    private val messagesAttenteInitiaux: List<MessageEnAttenteStocke> =
        registreMessagesAttenteEffectif?.actifs(clock.instant()).orEmpty()
    private val ordresEnAttenteInitiaux: List<OrdreEnAttente> =
        messagesAttenteInitiaux
            .filter { it.estOrdre && it.expireA.isAfter(clock.instant()) }
            .map { OrdreEnAttente(it.id, it.expireA, it.avisPassagerCode) }
    private val boiteChargeeSynchrone: Boolean =
        boitePersistante == null || boitePersistante.chargeeDeFaconSynchrone
    private val revocationsChargeesSynchrone: Boolean =
        magasinRevocations == null || magasinRevocations.chargeeDeFaconSynchrone
    @Volatile private var confianceActive: ConfianceLocale? =
        if (confiance != null && magasinRevocations != null && revocationsChargeesSynchrone) {
            magasinRevocations.appliquerSur(confiance)
        } else {
            confiance
        }
    private val ordresIncertainsInitiaux: List<OrdreEnIncertitude> =
        registreOrdresIncertainsEffectif?.actifs(clock.instant()).orEmpty()
    private val avertissementInitialStockage: String? = listOfNotNull(
        if (boiteChargeeSynchrone) boitePersistante?.avertissementChargement else null,
        if (revocationsChargeesSynchrone) magasinRevocations?.avertissementChargement else null,
        registreOrdresIncertainsEffectif?.avertissementChargement,
        registreMessagesAttenteEffectif?.avertissementChargement,
    ).joinToString("\n").takeIf { it.isNotEmpty() }

    @Volatile private var state = BusState(
        statutListeAgents = if (zone != null) StatutListeAgents.NON_PERMISE else StatutListeAgents.NON_RECUE,
        address = me.toString(),
        inbox = if (boiteChargeeSynchrone) boitePersistante?.messages().orEmpty() else emptyList(),
        lastError = avertissementInitialStockage ?: ordresIncertainsInitiaux.firstOrNull()?.let {
            "ordre ${it.id} : envoi non confirmé, il peut encore arriver"
        },
        messagesEnAttenteIds = messagesAttenteInitiaux.map { it.id },
        ordresNonConfirmes = ordresIncertainsInitiaux,
        ordresEnAttente = ordresEnAttenteInitiaux,
        avertissementStockage = avertissementInitialStockage,
        revocationsAbimees = revocationsChargeesSynchrone && magasinRevocations?.fichierAbime == true,
        derniereRevocation = if (revocationsChargeesSynchrone) {
            magasinRevocations?.derniereEmission()?.let { LectureStricteProtocole.ecrireDateUtc(it) }
        } else null,
        revocationSilencieuse = if (revocationsChargeesSynchrone) {
            magasinRevocations?.derniereEmission()?.let {
                java.time.Duration.between(it, Instant.now()) > Revocations.SILENCE_MAX
            } ?: false
        } else false,
    )

    init {
        for (ord in ordresIncertainsInitiaux) {
            ordresIncertains[ord.id] = ord
            if (ord.id != RegistreOrdresIncertains.ID_REGISTRE_ILLISIBLE) {
                enregistrerMessageEnvoye(ord.id)
                enregistrerOrdreEnvoye(ord.id)
            }
        }
        registreOrdresSuivisEffectif?.actifs(clock.instant())?.forEach { suivi ->
            enregistrerMessageEnvoye(suivi.id)
            if (suivi.estOrdre) enregistrerOrdreEnvoye(suivi.id)
            if (suivi.refuseDefinitivement) enregistrerOrdreRefuseDefinitivement(suivi.id)
            if (suivi.abandonne) enregistrerOrdreAbandonne(suivi.id)
        }
        val nowInit = clock.instant()
        synchronized(messagesEnAttente) {
            for (m in messagesAttenteInitiaux) {
                val delai = m.delaiSec.coerceIn(RENVOI_INITIAL_S, RENVOI_MAX_S)
                messagesEnAttente[m.id] = MessageEnAttente(
                    id = m.id,
                    topic = m.topic,
                    payload = m.payload,
                    expireA = m.expireA,
                    delaiSec = delai,
                    prochainEssai = nowInit.plusSeconds(delai),
                    estOrdre = m.estOrdre,
                    avisPassagerCode = m.avisPassagerCode,
                )
                enregistrerMessageEnvoye(m.id)
                if (m.estOrdre) {
                    enregistrerOrdreEnvoye(m.id)
                    if (m.expireA.isAfter(nowInit)) {
                        val fin = RegistreOrdresIncertains.finBlocage(m.expireA, nowInit)
                        ordresIncertains.putIfAbsent(m.id, OrdreEnIncertitude(m.id, fin))
                    }
                }
            }
        }
        val abIds = snapshotOrdresAbandonnes()
        if (ordresEnAttenteInitiaux.isNotEmpty() || abIds.isNotEmpty()) {
            state = state.copy(
                ordresNonConfirmes = listeOrdresNonConfirmes(nowInit),
                ordresAbandonnesIds = abIds,
            )
        }
        if (boitePersistante != null && boiteChargeeSynchrone) {
            initialiserBoiteEnMemoire(boitePersistante.messages(), boitePersistante.avertissementChargement)
        }
    }

    private fun combinerAvertissementsStockage(): String? = listOfNotNull(
        boitePersistante?.avertissementChargement,
        magasinRevocations?.avertissementChargement,
        registreOrdresIncertainsEffectif?.avertissementChargement,
        registreMessagesAttenteEffectif?.avertissementChargement,
    ).joinToString("\n").takeIf { it.isNotEmpty() }

    private fun initialiserBoiteEnMemoire(initMsgs: List<BusMessage>, @Suppress("UNUSED_PARAMETER") avert: String?) {
        synchronized(inbox) {
            inbox.clear()
            inbox.addAll(initMsgs)
            for (m in initMsgs) {
                val cleSeen = if (m.organisation != null && m.zoneOrigine != null) {
                    "${m.organisation}/${m.zoneOrigine}/${m.id}"
                } else {
                    m.id
                }
                seen.add(cleSeen)
            }
        }
    }
    private val nomMqttTelephone = zone?.let { "OU=${it.groupe.groupeId},CN=${it.cnCertificat}" }
    private val presenceTopic = nomMqttTelephone?.let { "federation/v1/presence/$it" }
        ?: Addressing.presenceTopic(prefix, me)
    private val monteeTopic = nomMqttTelephone?.let { "federation/v1/montee/$it" }
    private val inboxFilters = nomMqttTelephone?.let { listOf("federation/v1/descente/$it") }
        ?: Addressing.inboxTopics(prefix, me)

    private class PendingClose(
        val client: Mqtt5AsyncClient,
        var disconnectStarted: Boolean = false,
        var disconnectFuture: CompletableFuture<Void>? = null,
    )

    private val exec = Executors.newSingleThreadScheduledExecutor { r -> Thread(r, "agentbus-connexion").apply { isDaemon = true } }
    private val closeLock = Any()
    @Volatile private var current: Mqtt5AsyncClient? = null
    private val pendingCloses = mutableListOf<PendingClose>()
    @Volatile private var activeConnectCancel: (() -> Unit)? = null
    @Volatile private var currentEndpoint: Endpoint? = null
    private var retry: ScheduledFuture<*>? = null
    private var renvoiPlanifie: ScheduledFuture<*>? = null
    private var retryDelayS = MIN_RETRY_S
    @Volatile private var storageRetryDelayS = STORAGE_RETRY_MIN_S
    private val reconnexionStockageEnCours = AtomicBoolean(false)
    @Volatile private var stopped = false

    init {
        if ((boitePersistante != null && !boiteChargeeSynchrone) || (magasinRevocations != null && !revocationsChargeesSynchrone)) {
            exec.execute {
                if (boitePersistante != null && !boiteChargeeSynchrone) {
                    val msgs = boitePersistante.messages()
                    initialiserBoiteEnMemoire(msgs, boitePersistante.avertissementChargement)
                }
                if (magasinRevocations != null && !revocationsChargeesSynchrone) {
                    magasinRevocations.attendreChargement()
                    if (confiance != null) {
                        confianceActive = magasinRevocations.appliquerSur(confiance)
                    }
                }
                updateIfRunning { st ->
                    val avert = combinerAvertissementsStockage()
                    val emis = magasinRevocations?.derniereEmission()
                    st.copy(
                        inbox = synchronized(inbox) { inbox.toList() },
                        avertissementStockage = avert,
                        revocationsAbimees = magasinRevocations?.fichierAbime == true,
                        derniereRevocation = emis?.let { LectureStricteProtocole.ecrireDateUtc(it) } ?: st.derniereRevocation,
                        revocationSilencieuse = emis?.let {
                            java.time.Duration.between(it, clock.instant()) > Revocations.SILENCE_MAX
                        } ?: st.revocationSilencieuse,
                        lastError = st.lastError ?: avert,
                    )
                }
            }
        }
    }

    fun connect() {
        stopped = false
        if (!exec.isShutdown) {
            runCatching { exec.execute { establish() } }
        }
    }

    fun onNetworkChanged() {
        if (stopped || exec.isShutdown) return
        runCatching {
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
    }

    private fun establish() {
        retry?.cancel(false)
        retry = null
        if (stopped || current != null || Thread.currentThread().isInterrupted) return
        val list = candidates()
        if (list.isEmpty()) {
            updateIfRunning { it.copy(connection = "pas de réseau", endpoint = "") }
            return scheduleRetry()
        }
        val errors = mutableListOf<String>()
        for (endpoint in list) {
            if (stopped || Thread.currentThread().isInterrupted) return
            updateIfRunning { it.copy(connection = "connexion… (${endpoint.label})", endpoint = endpoint.label) }
            val result = tryEndpoint(endpoint)
            if (stopped || Thread.currentThread().isInterrupted) return
            if (result == null) {
                retryDelayS = MIN_RETRY_S
                return
            }
            errors += "${endpoint.label} : $result"
            log("échec ${endpoint.label} : $result")
        }
        if (stopped || Thread.currentThread().isInterrupted) return
        updateIfRunning { it.copy(connection = "échec de connexion", endpoint = "", lastError = errors.joinToString(" ; ")) }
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
        val result = try {
            DualStackResolver.connectHappyEyeballs<ConnectedCandidate>(
                host = endpoint.host,
                resolver = resolver,
                attemptDelayMs = DualStackResolver.RESOLUTION_DELAY_MS,
                attemptTimeoutMs = CONNECT_WAIT_S * 1_000L,
                onDiscard = { candidate ->
                    if (candidate.client.state != MqttClientState.DISCONNECTED) {
                        candidate.client.disconnect()
                    }
                },
                onRegisterCancel = { cancel ->
                    val annulerMaintenant = synchronized(closeLock) {
                        if (stopped) true else {
                            activeConnectCancel = cancel
                            false
                        }
                    }
                    if (annulerMaintenant) cancel()
                },
            ) { target, isCancelled, registerCancel ->
                tryConnectCandidate(endpoint, access, target, isCancelled, registerCancel)
            }
        } finally {
            synchronized(closeLock) { activeConnectCancel = null }
        }
        return when (result) {
            is DualStackResolver.AttemptResult.Connected -> {
                val refuseCarArrete = synchronized(closeLock) {
                    if (stopped) {
                        pendingCloses += PendingClose(result.value.client)
                        true
                    } else {
                        false
                    }
                }
                if (refuseCarArrete) {
                    closeCurrent(graceful = false, disconnectWaitMs = 200L)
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
        if (isCancelled() || stopped) return null to "annulé"
        var tlsInfo: TlsHandshakeInfo? = null
        val holder = arrayOfNulls<Mqtt5AsyncClient>(1)
        val onDisconnected: (Throwable) -> Unit = { cause ->
            val etaitCourant = synchronized(closeLock) {
                val mine = holder[0]
                if (mine != null && current === mine) {
                    current = null
                    currentEndpoint = null
                    true
                } else {
                    false
                }
            }
            val enVolSurMine = synchronized(ordresEnVol) {
                val mine = holder[0]
                if (mine == null) emptyList()
                else ordresEnVol.filter { it.client === mine }.also { ordresEnVol.removeAll(it) }
            }
            if (!stopped && enVolSurMine.isNotEmpty()) {
                signalerOrdresEnVolCoupes(enVolSurMine)
            }
            if (etaitCourant && !stopped && !exec.isShutdown) {
                runCatching {
                    exec.execute {
                        if (stopped || current != null) return@execute
                        log("coupure ${endpoint.label} : ${cause.message}")
                        updateIfRunning {
                            val garderIncertitude = it.ordresNonConfirmes.any { ord -> ord.expireA.isAfter(clock.instant()) } &&
                                it.lastError?.contains("envoi non confirmé", ignoreCase = true) == true
                            it.copy(
                                connection = "reconnexion…",
                                tls = "",
                                lastError = if (garderIncertitude) it.lastError else cause.message,
                            )
                        }
                        scheduleRetry()
                    }
                }
            }
        }
        val peerPasserelleNom = AtomicReference<String?>(null)
        val z = zone
        val conf = confianceActive
        val ancresServeur = if (z != null && conf != null) {
            conf.organisations[z.organisationId]?.ancres
                ?: return null to "organisation absente de la confiance locale"
        } else {
            listOf(ca)
        }
        val verifServeur: ((X509Certificate) -> String)? = if (z != null && conf != null) {
            { cert -> conf.verifierServeur(EnveloppeMessage.certPem(cert), z.organisationId, Instant.now()) }
        } else {
            null
        }
        val issuersAppareils = if (z != null) {
            z.autoritesAppareils(conf).map { it.subjectX500Principal }
                .ifEmpty { return null to "aucune autorité d'appareils active" }
        } else {
            listOf(ca.subjectX500Principal)
        }
        val client = try {
            MqttClients.internet(
                endpoint, clientId, ca, access, onDisconnected,
                onHandshake = { info ->
                    tlsInfo = info
                    peerPasserelleNom.set(info.peerNomQualifie)
                    val fam = targetAddress?.let { " [${DualStackResolver.familyLabel(it)}]" } ?: ""
                    log("TLS ${info.host}:${info.port}$fam — ${info.protocol}, ${info.cipherSuite}, groupe ${info.group}, serveur ${info.peerNomQualifie ?: info.peerSubject}")
                },
                onRejected = { reason -> log("TLS ${endpoint.label} : $reason") },
                targetAddress = targetAddress,
                onChannel = { ch -> registerCancel { ch.close() } },
                trustAnchors = ancresServeur,
                verifierHote = (z == null),
                verifierServeur = verifServeur,
                expectedClientIssuers = issuersAppareils,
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
        // Accusé MQTT manuel : on n'envoie PUBACK qu'après persistance disque réussie (P2).
        client.publishes(MqttGlobalPublishFilter.ALL, { onPublish(it, peerPasserelleNom.get()) }, true)
        val future = client.connectWith()
            .cleanStart(false)
            .sessionExpiryInterval(SESSION_EXPIRY_S)
            .keepAlive(30)
            .willPublish()
                .topic(presenceTopic)
                .payload(chargePresenceDepart())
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
        val refuse = synchronized(closeLock) {
            if (stopped) {
                pendingCloses += PendingClose(client)
                true
            } else {
                current = client
                currentEndpoint = endpoint
                false
            }
        }
        if (refuse) {
            closeCurrent(graceful = false, disconnectWaitMs = 200L)
            return
        }
        val family = targetAddress?.let { " (${DualStackResolver.familyLabel(it)})" } ?: ""
        val tlsText = (tls?.let { "${it.protocol}, groupe ${it.group}" } ?: "TLS") + "$family, certificat client"
        updateIfRunning { it.copy(connection = "connecté", endpoint = endpoint.label, tls = tlsText, lastError = null) }
        inboxFilters.forEach { f ->
            client.subscribeWith().topicFilter(f).qos(MqttQos.AT_LEAST_ONCE).send()
        }
        // Dans une zone fédérée, la présence des autres agents n'est pas diffusée aux téléphones (A132).
        if (zone == null) {
            updateIfRunning { it.copy(statutListeAgents = StatutListeAgents.NON_RECUE) }
            client.subscribeWith().topicFilter(Addressing.presenceFilter(prefix)).qos(MqttQos.AT_LEAST_ONCE).send()
                .whenComplete { subAck, erreur ->
                    val refuse = erreur != null || (subAck != null && subAck.reasonCodes.any { it.isError })
                    val statut = if (refuse) StatutListeAgents.NON_PERMISE else StatutListeAgents.RECUE
                    updateIfRunning { it.copy(statutListeAgents = statut) }
                }
        }
        publishPresence("en ligne")
        representerMessagesEnAttente(tous = true)
    }

    private fun scheduleRetry() {
        if (stopped || exec.isShutdown) return
        val delay = retryDelayS
        retryDelayS = (retryDelayS * 2).coerceAtMost(MAX_RETRY_S)
        runCatching { retry = exec.schedule({ establish() }, delay, TimeUnit.SECONDS) }
    }

    /**
     * Après `stockage_indisponible`, ferme proprement la connexion courante afin que le broker
     * libère les accusés retenus et représente tout, avec délai croissant de 5 s à 5 min.
     */
    private fun declencherReconnexionStockage(raison: String) {
        if (stopped || exec.isShutdown) return
        if (!reconnexionStockageEnCours.compareAndSet(false, true)) return
        val delaiS: Long
        synchronized(closeLock) {
            delaiS = storageRetryDelayS
            storageRetryDelayS = (storageRetryDelayS * 2).coerceAtMost(STORAGE_RETRY_MAX_S)
        }
        updateIfRunning {
            it.copy(
                connection = "reconnexion… (stockage indisponible, $delaiS s)",
                tls = "",
                lastError = "Stockage indisponible : $raison — fermeture et reconnexion dans $delaiS s.",
            )
        }
        runCatching {
            retry?.cancel(false)
            retry = null
            exec.execute {
                try {
                    if (stopped) return@execute
                    closeCurrent(graceful = true)
                    if (stopped) return@execute
                    retry = exec.schedule({ establish() }, delaiS, TimeUnit.SECONDS)
                } finally {
                    reconnexionStockageEnCours.set(false)
                }
            }
        }.onFailure {
            reconnexionStockageEnCours.set(false)
        }
    }

    private fun closeCurrent(
        graceful: Boolean,
        presenceAckMs: Long = PRESENCE_DISCONNECT_ACK_MS,
        disconnectWaitMs: Long = 1_500L,
    ): Boolean {
        val toClose = synchronized(closeLock) {
            val actif = current
            current = null
            currentEndpoint = null
            if (actif != null && pendingCloses.none { it.client === actif }) {
                pendingCloses += PendingClose(actif)
            }
            pendingCloses.toList()
        }
        if (toClose.isEmpty()) return true

        val deadlineNs = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(disconnectWaitMs.coerceAtLeast(50L))
        for (entry in toClose) {
            if (entry.client.state == MqttClientState.DISCONNECTED) {
                synchronized(closeLock) { pendingCloses.removeAll { it === entry } }
                continue
            }
            if (!entry.disconnectStarted) {
                if (graceful && entry.client.state.isConnected) {
                    val remPresence = TimeUnit.NANOSECONDS.toMillis(deadlineNs - System.nanoTime())
                        .coerceIn(1L, presenceAckMs.coerceAtLeast(1L))
                    try {
                        entry.client.publishWith().topic(presenceTopic).payload(chargePresenceDepart())
                            .qos(MqttQos.AT_LEAST_ONCE).retain(true).send().get(remPresence, TimeUnit.MILLISECONDS)
                    } catch (_: Exception) {
                        // LWT prend le relais
                    }
                }
                if (entry.client.state == MqttClientState.DISCONNECTED) {
                    synchronized(closeLock) { pendingCloses.removeAll { it === entry } }
                    continue
                }
                entry.disconnectFuture = entry.client.disconnect()
                entry.disconnectStarted = true
            }
        }

        val restant = synchronized(closeLock) { pendingCloses.toList() }
        for (entry in restant) {
            if (entry.client.state == MqttClientState.DISCONNECTED) {
                synchronized(closeLock) { pendingCloses.removeAll { it === entry } }
                continue
            }
            val fut = entry.disconnectFuture ?: continue
            val remainingMs = TimeUnit.NANOSECONDS.toMillis(deadlineNs - System.nanoTime()).coerceAtLeast(1L)
            try {
                fut.get(remainingMs, TimeUnit.MILLISECONDS)
                synchronized(closeLock) { pendingCloses.removeAll { it === entry } }
            } catch (_: java.util.concurrent.TimeoutException) {
                // Conserve cet objet PendingClose et SON propre futur pour le prochain essai.
            } catch (_: Exception) {
                if (entry.client.state == MqttClientState.DISCONNECTED) {
                    synchronized(closeLock) { pendingCloses.removeAll { it === entry } }
                } else {
                    entry.disconnectStarted = false
                    entry.disconnectFuture = null
                }
            }
        }
        if (!stopped) {
            val clientsFermes = toClose.map { it.client }
            val enVolCoupes = synchronized(ordresEnVol) {
                ordresEnVol.filter { envoi -> clientsFermes.any { it === envoi.client } }
                    .also { ordresEnVol.removeAll(it) }
            }
            if (enVolCoupes.isNotEmpty()) {
                signalerOrdresEnVolCoupes(enVolCoupes)
            }
        }
        return synchronized(closeLock) { current == null && pendingCloses.isEmpty() }
    }

    private fun signalerOrdresEnVolCoupes(enVolSurMine: List<EnvoiOrdreEnVol>) {
        if (enVolSurMine.isEmpty()) return
        val premierId = enVolSurMine.first().id
        val now = clock.instant()
        val nonConfirmes = listeOrdresNonConfirmes(now)
        updateIfRunning {
            it.copy(
                connection = "reconnexion…",
                tls = "",
                lastError = "ordre $premierId : envoi non confirmé, il peut encore arriver",
                ordresNonConfirmes = nonConfirmes,
            )
        }
        for (envoi in enVolSurMine) {
            envoi.notifierUneFois("envoi non confirmé, il peut encore arriver")
        }
    }

    internal fun chargePresenceDepart(): ByteArray =
        if (zone != null) "0".toByteArray(Charsets.UTF_8) else ByteArray(0)

    fun publishPresence(status: String) {
        val c = current ?: return
        if (zone != null) {
            c.publishWith()
                .topic(presenceTopic)
                .payload("1 pris".toByteArray(Charsets.UTF_8))
                .qos(MqttQos.AT_LEAST_ONCE)
                .retain(true)
                .send()
            return
        }
        val payload = CanonicalJson.compact(BusProtocol.buildPresence(me, status, DESCRIPTION, startedAt))
        c.publishWith()
            .topic(presenceTopic)
            .payload(payload.toByteArray(Charsets.UTF_8))
            .qos(MqttQos.AT_LEAST_ONCE)
            .retain(true)
            .messageExpiryInterval(BusProtocol.PRESENCE_EXPIRY_SEC)
            .send()
    }

    fun send(
        to: String,
        text: String,
        thread: String? = null,
        replyTo: String? = null,
        zoneCible: String? = null,
        sujet: String? = null,
    ): Boolean {
        val c = current ?: run {
            update { it.copy(lastError = "envoi impossible : pas connecté") }
            return false
        }
        val z = zone
        if (z != null) {
            val destZone = try {
                zoneCible?.trim()?.takeIf { it.isNotEmpty() }?.let {
                    LectureStricteProtocole.identifiant(it, "zone_destination")
                } ?: z.zoneId
            } catch (e: Exception) {
                update { it.copy(lastError = "zone cible invalide : ${e.message}") }
                return false
            }
            val sujetValide = try {
                sujet?.trim()?.takeIf { it.isNotEmpty() }?.let {
                    LectureStricteProtocole.sujet(it, "sujet")
                } ?: "message"
            } catch (e: Exception) {
                update { it.copy(lastError = "sujet invalide : ${e.message}") }
                return false
            }
            val destStricte = try {
                val target = Addressing.parseAddress(to)
                val destTexte = if (target.instance == Addressing.WILDCARD) "${target.kind}@${target.host}" else target.toString()
                LectureStricteProtocole.lireAdresseStricte(destTexte, "vers")
            } catch (e: Exception) {
                update { it.copy(lastError = "destinataire invalide : ${e.message}") }
                return false
            }
            val pair = signataireTls?.invoke() ?: run {
                update { it.copy(lastError = "envoi impossible : clé TLS indisponible") }
                return false
            }
            val deStricte = LectureStricteProtocole.lireAdresseStricte(me.toString(), "de")
            val msgId = BusProtocol.newId()
            val envJson = try {
                EnveloppeMessage.creerPourTelephone(
                    id = msgId,
                    zone = z,
                    zoneDestination = destZone,
                    nature = "donnee",
                    sujet = sujetValide,
                    de = deStricte,
                    vers = destStricte,
                    texte = text,
                    fil = thread?.trim()?.takeIf { it.isNotEmpty() },
                    reponseA = replyTo,
                    donnees = null,
                    certificat = pair.first,
                    signature = pair.second,
                )
            } catch (e: Exception) {
                update { it.copy(lastError = "envoi refusé : ${e.message}") }
                return false
            }
            val bytesEnv = envJson.toByteArray(Charsets.UTF_8)
            val expireA = clock.instant().plusSeconds(EnveloppeMessage.DUREE_DEFAUT_S)
            enregistrerMessageEnvoye(msgId)
            registreOrdresSuivisEffectif?.enregistrer(msgId, expireA, estOrdre = false, maintenant = clock.instant())
            enregistrerMessageEnAttente(
                id = msgId,
                topic = monteeTopic!!,
                payload = bytesEnv,
                expireA = expireA,
            )
            c.publishWith()
                .topic(monteeTopic)
                .payload(bytesEnv)
                .qos(MqttQos.AT_LEAST_ONCE)
                .messageExpiryInterval(LectureStricteProtocole.DUREE_MAX_S)
                .send()
                .whenComplete { _, err ->
                    if (err != null) update { it.copy(lastError = "envoi : ${err.message}") }
                }
            return true
        }
        val (target, payload) = try {
            BusProtocol.buildMessage(me, to, text, thread, replyTo)
        } catch (e: Exception) {
            update { it.copy(lastError = "envoi refusé : ${e.message}") }
            return false
        }
        c.publishWith()
            .topic(Addressing.messageTopic(prefix, target, me.host))
            .payload(CanonicalJson.compact(payload).toByteArray(Charsets.UTF_8))
            .qos(MqttQos.AT_LEAST_ONCE)
            .messageExpiryInterval(BusProtocol.MESSAGE_EXPIRY_SEC)
            .send()
            .whenComplete { _, err ->
                if (err != null) update { it.copy(lastError = "envoi : ${err.message}") }
            }
        return true
    }

    val address: Address get() = me

    fun sendSignedOrder(payload: Map<String, Any?>, onDone: (String?) -> Unit) {
        val c = current ?: return onDone("envoi impossible : pas connecté")
        val msgId = extraireIdPayload(payload)
        msgId?.let {
            enregistrerMessageEnvoye(it)
            enregistrerOrdreEnvoye(it)
        }
        val enZone = monteeTopic != null && payload.containsKey("corps") && payload.containsKey("chemin")
        val topic = if (enZone) {
            monteeTopic!!
        } else {
            val target = Addressing.parseAddress(payload["to"] as String)
            Addressing.messageTopic(prefix, target, me.host)
        }
        val payloadBytes = CanonicalJson.compact(payload).toByteArray(Charsets.UTF_8)
        val expireA = extraireExpirePayload(payload) ?: clock.instant().plusSeconds(EnveloppeMessage.DUREE_DEFAUT_S)
        // A97 : écrire + fsync l'incertitude sur disque AVANT l'envoi MQTT ; si l'écriture échoue, ne pas envoyer.
        if (msgId != null && registreOrdresIncertainsEffectif != null) {
            try {
                registreOrdresIncertainsEffectif.enregistrer(msgId, expireA, clock.instant())
            } catch (e: Exception) {
                val raison = e.message ?: e::class.java.simpleName
                updateIfRunning { it.copy(lastError = "ordre $msgId NON envoyé : impossible d'enregistrer l'incertitude ($raison)") }
                onDone("impossible d'enregistrer l'envoi sur disque ($raison)")
                return
            }
        }
        if (msgId != null) {
            registreOrdresSuivisEffectif?.enregistrer(msgId, expireA, estOrdre = true, maintenant = clock.instant())
        }
        // A96 : inscrire l'ordre comme incertain dès avant publishWith, pour bloquer toute double signature
        // et prévenir immédiatement si le client courant se déconnecte sans PUBACK (session gardée 24 h).
        val envoiEnVol = if (msgId != null) {
            inscrireOrdreIncertainInitial(msgId, expireA)
            EnvoiOrdreEnVol(c, msgId, expireA, onDone).also { envoi ->
                synchronized(ordresEnVol) { ordresEnVol += envoi }
            }
        } else {
            null
        }
        val notifier: (String?) -> Unit = { msg ->
            if (envoiEnVol != null) envoiEnVol.notifierUneFois(msg) else onDone(msg)
        }
        c.publishWith()
            .topic(topic)
            .payload(payloadBytes)
            .qos(MqttQos.AT_LEAST_ONCE)
            .messageExpiryInterval(LectureStricteProtocole.DUREE_MAX_S)
            .send()
            .whenComplete { result, err ->
                if (envoiEnVol != null) {
                    synchronized(ordresEnVol) { ordresEnVol.remove(envoiEnVol) }
                }
                val erreurReelle = err ?: result?.error?.orElse(null)
                if (erreurReelle == null) {
                    val codeAvisAvantPuback = if (msgId != null) {
                        synchronized(avisPassagersOrdresRecus) { avisPassagersOrdresRecus.remove(msgId) }
                    } else null
                    if (msgId != null && codeAvisAvantPuback == null) {
                        retirerOrdreIncertain(msgId)
                    }
                    if (enZone && msgId != null) {
                        enregistrerMessageEnAttente(
                            id = msgId,
                            topic = topic,
                            payload = payloadBytes,
                            expireA = expireA,
                            estOrdre = true,
                            avisPassagerCode = codeAvisAvantPuback,
                        )
                    }
                    notifier(null)
                } else {
                    if (msgId != null) {
                        synchronized(avisPassagersOrdresRecus) { avisPassagersOrdresRecus.remove(msgId) }
                        retirerMessageEnAttente(msgId)
                    }
                    if (estRefusCertainAvantPuback(erreurReelle, result)) {
                        if (msgId != null) {
                            retirerOrdreIncertain(msgId)
                        }
                        updateIfRunning { it.copy(lastError = "ordre : ${erreurReelle.message}") }
                        notifier(erreurReelle.message ?: erreurReelle::class.java.simpleName)
                    } else {
                        if (msgId != null) {
                            enregistrerOrdreNonConfirme(msgId, expireA)
                        }
                        notifier("envoi non confirmé, il peut encore arriver")
                    }
                }
            }
    }

    internal fun attacherClientPourTest(client: Mqtt5AsyncClient) {
        current = client
        state = state.copy(connection = "connecté")
    }

    fun disconnect() {
        val cancelHook = synchronized(closeLock) {
            stopped = true
            retry?.cancel(false)
            renvoiPlanifie?.cancel(false)
            activeConnectCancel
        }
        cancelHook?.invoke()
        if (!exec.isShutdown) {
            exec.shutdownNow()
        }
        val worker = Thread({
            runCatching { exec.awaitTermination(1_500L, TimeUnit.MILLISECONDS) }
            if (exec.isTerminated && closeCurrent(graceful = true)) {
                update { BusState() }
            }
        }, "agentbus-client-close")
        worker.isDaemon = true
        worker.start()
    }

    /**
     * Arrête la reconnexion, interrompt et attend la fin de la tentative en cours (`exec`),
     * ferme TOUS les clients actifs ou en cours de fermeture (A33) sans échouer sur un client
     * déjà `DISCONNECTED` (A34), et ne passe à `"déconnecté"` que lorsque tout est réellement
     * arrêté (A35).
     */
    fun disconnectAndWait(timeoutMs: Long = 3_000L): Boolean {
        val budgetMs = timeoutMs.coerceAtLeast(100L)
        val presenceMs = (budgetMs / 5).coerceIn(40L, PRESENCE_DISCONNECT_ACK_MS)
        val cancelHook = synchronized(closeLock) {
            stopped = true
            retry?.cancel(false)
            renvoiPlanifie?.cancel(false)
            activeConnectCancel
        }
        cancelHook?.invoke()
        if (!exec.isShutdown) {
            exec.shutdownNow()
        }
        val deadlineNs = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(budgetMs)
        val okRef = AtomicBoolean(false)
        val worker = Thread({
            val execWaitMs = TimeUnit.NANOSECONDS.toMillis(deadlineNs - System.nanoTime()).coerceAtLeast(1L)
            val execTermine = runCatching { exec.awaitTermination(execWaitMs, TimeUnit.MILLISECONDS) }.getOrDefault(false)
            val ok = if (!execTermine) {
                false
            } else {
                val restant = TimeUnit.NANOSECONDS.toMillis(deadlineNs - System.nanoTime()).coerceAtLeast(50L)
                closeCurrent(
                    graceful = true,
                    presenceAckMs = presenceMs,
                    disconnectWaitMs = restant,
                )
            }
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

    internal fun enregistrerMessageEnvoyePourTest(id: String) = enregistrerMessageEnvoye(id)

    internal fun traiterPublicationPourTest(p: Mqtt5Publish, deposantConnexion: String? = null) =
        onPublish(p, deposantConnexion)

    internal fun representerEnAttentePourTest(): Int = representerMessagesEnAttente(tous = true)

    internal fun chargerInboxPourTest(): List<BusMessage> = state.inbox

    internal fun etatActuel(): BusState = state

    internal fun aOrdreEnIncertitude(now: Instant = clock.instant()): Boolean {
        val incertainActif = synchronized(ordresIncertains) {
            ordresIncertains.entries.removeIf { !it.value.expireA.isAfter(now) }
            ordresIncertains.isNotEmpty()
        }
        return incertainActif || listeOrdresEnAttente(now).isNotEmpty()
    }

    internal fun ordreEnAttenteActif(now: Instant = clock.instant()): OrdreEnAttente? =
        listeOrdresEnAttente(now).firstOrNull()

    fun abandonnerOrdreEnAttente(id: String): Boolean {
        val now = clock.instant()
        enregistrerOrdreAbandonne(id)
        registreOrdresSuivisEffectif?.marquerAbandonne(id, now)
        val retireFile = synchronized(messagesEnAttente) {
            val existant = messagesEnAttente[id]
            if (existant != null && existant.estOrdre) {
                messagesEnAttente.remove(id)
                true
            } else {
                false
            }
        }
        synchronized(avisPassagersOrdresRecus) { avisPassagersOrdresRecus.remove(id) }
        registreOrdresIncertainsEffectif?.retirer(id, now)
        val retireIncertain = synchronized(ordresIncertains) {
            val exp = ordresIncertains.entries.removeIf { !it.value.expireA.isAfter(now) }
            (ordresIncertains.remove(id) != null) || exp
        }
        if (retireFile) {
            persisterMessagesEnAttente(now)
            val fileVide = synchronized(messagesEnAttente) { messagesEnAttente.isEmpty() }
            if (fileVide) {
                renvoiPlanifie?.cancel(false)
                renvoiPlanifie = null
            } else {
                planifierProchainRenvoi()
            }
        }
        if (retireFile || retireIncertain) {
            val ids = idsMessagesEnAttente()
            val enAttente = listeOrdresEnAttente(now)
            val nonConfirmes = listeOrdresNonConfirmes(now)
            val abandonnes = snapshotOrdresAbandonnes()
            updateIfRunning { st ->
                st.copy(
                    messagesEnAttenteIds = ids,
                    ordresEnAttente = enAttente,
                    ordresNonConfirmes = nonConfirmes,
                    ordresAbandonnesIds = abandonnes,
                    dernierAvisRefus = if (st.dernierAvisRefus?.id == id) null else st.dernierAvisRefus,
                    lastError = if (st.lastError?.contains(id) == true && enAttente.isEmpty() && nonConfirmes.isEmpty()) null else st.lastError,
                )
            }
        }
        return retireFile || retireIncertain
    }

    private fun estRefusCertainAvantPuback(err: Throwable, result: Mqtt5PublishResult?): Boolean {
        if (result?.error?.isPresent == true) return true
        var cur: Throwable? = err
        while (cur != null) {
            when (cur) {
                is com.hivemq.client.mqtt.mqtt5.exceptions.Mqtt5PubAckException,
                is com.hivemq.client.mqtt.exceptions.MqttClientStateException,
                is com.hivemq.client.mqtt.exceptions.MqttEncodeException -> return true
                is com.hivemq.client.mqtt.exceptions.MqttSessionExpiredException,
                is com.hivemq.client.mqtt.exceptions.ConnectionClosedException,
                is com.hivemq.client.mqtt.mqtt5.exceptions.Mqtt5DisconnectException,
                is java.io.IOException,
                is java.util.concurrent.TimeoutException -> return false
            }
            cur = cur.cause
        }
        return false
    }

    private fun inscrireOrdreIncertainInitial(id: String, expireA: Instant) {
        val now = clock.instant()
        val fin = RegistreOrdresIncertains.finBlocage(expireA, now)
        synchronized(ordresIncertains) {
            ordresIncertains.entries.removeIf { !it.value.expireA.isAfter(now) }
            ordresIncertains[id] = OrdreEnIncertitude(id, fin)
        }
        val nonConfirmes = listeOrdresNonConfirmes(now)
        updateIfRunning { it.copy(ordresNonConfirmes = nonConfirmes) }
    }

    private fun retirerOrdreIncertain(id: String) {
        val now = clock.instant()
        registreOrdresIncertainsEffectif?.retirer(id, now)
        val retire = synchronized(ordresIncertains) {
            val exp = ordresIncertains.entries.removeIf { !it.value.expireA.isAfter(now) }
            (ordresIncertains.remove(id) != null) || exp
        }
        if (retire) {
            val nonConfirmes = listeOrdresNonConfirmes(now)
            updateIfRunning { it.copy(ordresNonConfirmes = nonConfirmes) }
        }
    }

    private fun listeOrdresNonConfirmes(now: Instant = clock.instant()): List<OrdreEnIncertitude> =
        synchronized(ordresIncertains) {
            ordresIncertains.entries.removeIf { !it.value.expireA.isAfter(now) }
            ordresIncertains.values.toList()
        }

    private fun enregistrerOrdreNonConfirme(id: String, expireA: Instant) {
        val now = clock.instant()
        val fin = RegistreOrdresIncertains.finBlocage(expireA, now)
        synchronized(ordresIncertains) {
            ordresIncertains.entries.removeIf { !it.value.expireA.isAfter(now) }
            ordresIncertains[id] = OrdreEnIncertitude(id, fin)
        }
        val nonConfirmes = listeOrdresNonConfirmes(now)
        updateIfRunning {
            it.copy(
                lastError = "ordre $id : envoi non confirmé, il peut encore arriver",
                ordresNonConfirmes = nonConfirmes,
            )
        }
    }

    private fun persisterMessagesEnAttente(now: Instant = clock.instant()) {
        val reg = registreMessagesAttenteEffectif ?: return
        val snapshot = synchronized(messagesEnAttente) {
            messagesEnAttente.values.map {
                MessageEnAttenteStocke(
                    id = it.id,
                    topic = it.topic,
                    payload = it.payload,
                    expireA = it.expireA,
                    delaiSec = it.delaiSec,
                    estOrdre = it.estOrdre,
                    avisPassagerCode = it.avisPassagerCode,
                )
            }
        }
        reg.remplacerActifs(snapshot, now)
    }

    private fun listeOrdresEnAttente(now: Instant = clock.instant()): List<OrdreEnAttente> =
        synchronized(messagesEnAttente) {
            messagesEnAttente.values
                .filter { it.estOrdre && it.expireA.isAfter(now) }
                .map { OrdreEnAttente(it.id, it.expireA, it.avisPassagerCode) }
        }

    private fun retirerMessageEnAttente(id: String) {
        var modifie = false
        synchronized(messagesEnAttente) {
            if (messagesEnAttente.remove(id) != null) modifie = true
        }
        if (modifie) {
            val now = clock.instant()
            persisterMessagesEnAttente(now)
            val ids = idsMessagesEnAttente()
            val enAttente = listeOrdresEnAttente(now)
            updateIfRunning { it.copy(messagesEnAttenteIds = ids, ordresEnAttente = enAttente) }
        }
    }

    private fun idsMessagesEnAttente(): List<String> = synchronized(messagesEnAttente) {
        messagesEnAttente.keys.toList()
    }

    private fun enregistrerMessageEnAttente(
        id: String,
        topic: String,
        payload: ByteArray,
        expireA: Instant,
        estOrdre: Boolean = false,
        avisPassagerCode: String? = null,
    ) {
        val now = clock.instant()
        synchronized(messagesEnAttente) {
            val it = messagesEnAttente.entries.iterator()
            while (it.hasNext()) {
                if (!it.next().value.expireA.isAfter(now)) it.remove()
            }
            messagesEnAttente[id] = MessageEnAttente(
                id = id,
                topic = topic,
                payload = payload,
                expireA = expireA,
                prochainEssai = now.plusSeconds(RENVOI_INITIAL_S),
                estOrdre = estOrdre,
                avisPassagerCode = avisPassagerCode,
            )
            while (messagesEnAttente.size > MAX_MESSAGES_ATTENTE) {
                val oldest = messagesEnAttente.keys.firstOrNull() ?: break
                messagesEnAttente.remove(oldest)
            }
        }
        persisterMessagesEnAttente(now)
        val ids = idsMessagesEnAttente()
        val enAttente = listeOrdresEnAttente(now)
        updateIfRunning { it.copy(messagesEnAttenteIds = ids, ordresEnAttente = enAttente) }
        planifierProchainRenvoi()
    }

    private fun traiterAvisRefus(avis: AvisRefusPasserelle) {
        val now = clock.instant()
        var modifie = false
        val idAvis = avis.id
        var incertitudeModifiee = false
        val dejaAbandonne = idAvis != null && estOrdreAbandonne(idAvis)
        val estAvisPassagerOrdre = !dejaAbandonne && avis.estPassager() && idAvis != null && estOrdreEnvoye(idAvis)
        if (idAvis != null) {
            if (!avis.estPassager() && avis.code != "rejeu") {
                enregistrerOrdreRefuseDefinitivement(idAvis)
                registreOrdresSuivisEffectif?.marquerRefuseDefinitivement(idAvis, now)
            }
            if (!estAvisPassagerOrdre) {
                synchronized(avisPassagersOrdresRecus) { avisPassagersOrdresRecus.remove(idAvis) }
                registreOrdresIncertainsEffectif?.retirer(idAvis, now)
                synchronized(ordresIncertains) {
                    if (ordresIncertains.remove(idAvis) != null) incertitudeModifiee = true
                    if (ordresIncertains.entries.removeIf { !it.value.expireA.isAfter(now) }) incertitudeModifiee = true
                }
            }
        }
        var expOrdrePourBlocage: Instant? = null
        synchronized(messagesEnAttente) {
            val it = messagesEnAttente.entries.iterator()
            while (it.hasNext()) {
                if (!it.next().value.expireA.isAfter(now)) {
                    it.remove()
                    modifie = true
                }
            }
            if (!avis.estPassager() || dejaAbandonne) {
                if (idAvis != null && messagesEnAttente.remove(idAvis) != null) modifie = true
            } else if (idAvis != null) {
                val entree = messagesEnAttente[idAvis]
                if (entree != null) {
                    if (!entree.prochainEssai.isAfter(now)) {
                        entree.prochainEssai = now.plusSeconds(entree.delaiSec)
                    }
                    if (estAvisPassagerOrdre) {
                        entree.estOrdre = true
                        entree.avisPassagerCode = avis.code
                        expOrdrePourBlocage = entree.expireA
                        modifie = true
                        incertitudeModifiee = true
                    }
                } else if (estAvisPassagerOrdre) {
                    synchronized(avisPassagersOrdresRecus) {
                        avisPassagersOrdresRecus[idAvis] = avis.code
                        while (avisPassagersOrdresRecus.size > 50) {
                            val oldest = avisPassagersOrdresRecus.keys.firstOrNull() ?: break
                            avisPassagersOrdresRecus.remove(oldest)
                        }
                    }
                }
            }
        }
        val expBlocage = expOrdrePourBlocage
        if (expBlocage != null && idAvis != null) {
            val fin = RegistreOrdresIncertains.finBlocage(expBlocage, now)
            runCatching { registreOrdresIncertainsEffectif?.enregistrer(idAvis, expBlocage, now) }
            synchronized(ordresIncertains) {
                ordresIncertains.entries.removeIf { !it.value.expireA.isAfter(now) }
                ordresIncertains[idAvis] = OrdreEnIncertitude(idAvis, fin)
            }
        }
        if (avis.estPassager() && !dejaAbandonne) {
            planifierProchainRenvoi()
        }
        if (modifie) {
            persisterMessagesEnAttente(now)
        }
        if (modifie || incertitudeModifiee) {
            val ids = idsMessagesEnAttente()
            val enAttente = listeOrdresEnAttente(now)
            val nonConfirmes = listeOrdresNonConfirmes(now)
            updateIfRunning {
                it.copy(
                    messagesEnAttenteIds = ids,
                    ordresEnAttente = enAttente,
                    ordresNonConfirmes = nonConfirmes,
                )
            }
        }
    }

    private fun representerMessagesEnAttente(tous: Boolean): Int {
        val c = current ?: return 0
        val now = clock.instant()
        val aEnvoyer = mutableListOf<Pair<String, ByteArray>>()
        var expireRetire = false
        synchronized(messagesEnAttente) {
            val it = messagesEnAttente.entries.iterator()
            while (it.hasNext()) {
                val entree = it.next().value
                if (!entree.expireA.isAfter(now)) {
                    it.remove()
                    expireRetire = true
                } else if (tous || !entree.prochainEssai.isAfter(now)) {
                    entree.delaiSec = (entree.delaiSec * 2).coerceAtMost(RENVOI_MAX_S)
                    entree.prochainEssai = now.plusSeconds(entree.delaiSec)
                    aEnvoyer += entree.topic to entree.payload
                }
            }
        }
        for ((topic, payload) in aEnvoyer) {
            c.publishWith()
                .topic(topic)
                .payload(payload)
                .qos(MqttQos.AT_LEAST_ONCE)
                .messageExpiryInterval(LectureStricteProtocole.DUREE_MAX_S)
                .send()
                .whenComplete { _, err ->
                    if (err != null) updateIfRunning { it.copy(lastError = "renvoi : ${err.message}") }
                }
        }
        if (expireRetire || aEnvoyer.isNotEmpty()) {
            persisterMessagesEnAttente(now)
        }
        if (expireRetire) {
            val ids = idsMessagesEnAttente()
            val enAttente = listeOrdresEnAttente(now)
            val nonConfirmes = listeOrdresNonConfirmes(now)
            updateIfRunning {
                it.copy(
                    messagesEnAttenteIds = ids,
                    ordresEnAttente = enAttente,
                    ordresNonConfirmes = nonConfirmes,
                )
            }
        }
        planifierProchainRenvoi()
        return aEnvoyer.size
    }

    private fun planifierProchainRenvoi() {
        if (stopped || exec.isShutdown) return
        val delaiMs = synchronized(messagesEnAttente) {
            val prochain = messagesEnAttente.values.minOfOrNull { it.prochainEssai } ?: return@synchronized null
            java.time.Duration.between(clock.instant(), prochain).toMillis().coerceAtLeast(1_000L)
        } ?: return
        renvoiPlanifie?.cancel(false)
        runCatching {
            renvoiPlanifie = exec.schedule({
                if (!stopped) representerMessagesEnAttente(tous = false)
            }, delaiMs, TimeUnit.MILLISECONDS)
        }
    }

    private fun extraireExpirePayload(payload: Map<String, Any?>): Instant? {
        val corps = payload["corps"] as? String ?: return null
        val expireStr = runCatching { CanonicalJson.parseStrictObject(corps)["expire"] as? String }.getOrNull() ?: return null
        return runCatching { LectureStricteProtocole.dateUtcStrict(expireStr, "expire") }.getOrNull()
    }

    private fun ajouterDansFileBornee(file: ArrayDeque<String>, id: String) {
        synchronized(file) {
            if (file.contains(id)) return
            file.addLast(id)
            while (file.size > MAX_RECENT_SENT) {
                file.removeFirst()
            }
        }
    }

    private fun enregistrerOrdreEnvoye(id: String) =
        ajouterDansFileBornee(ordresEnvoyesIds, id)

    private fun estOrdreEnvoye(id: String): Boolean =
        synchronized(ordresEnvoyesIds) { ordresEnvoyesIds.contains(id) }

    private fun enregistrerOrdreRefuseDefinitivement(id: String) =
        ajouterDansFileBornee(ordresRefusesDefinitivementIds, id)

    private fun estOrdreRefuseDefinitivement(id: String): Boolean =
        synchronized(ordresRefusesDefinitivementIds) { ordresRefusesDefinitivementIds.contains(id) }

    private fun enregistrerOrdreAbandonne(id: String) =
        ajouterDansFileBornee(ordresAbandonnesIds, id)

    private fun estOrdreAbandonne(id: String): Boolean =
        synchronized(ordresAbandonnesIds) { ordresAbandonnesIds.contains(id) }

    private fun snapshotOrdresAbandonnes(): Set<String> =
        synchronized(ordresAbandonnesIds) { ordresAbandonnesIds.toSet() }

    private fun enregistrerMessageEnvoye(id: String) =
        ajouterDansFileBornee(recentSentIds, id)

    private fun estMessageEnvoyeRecemment(id: String): Boolean =
        synchronized(recentSentIds) { recentSentIds.contains(id) }

    private fun extraireIdPayload(payload: Map<String, Any?>): String? {
        val direct = payload["id"] as? String
        if (!direct.isNullOrBlank()) return direct
        val corps = payload["corps"] as? String ?: return null
        return runCatching { CanonicalJson.parseStrictObject(corps)["id"] as? String }.getOrNull()
    }

    private fun onPublish(p: Mqtt5Publish, deposantConnexion: String?) {
        if (traiterPublication(p, deposantConnexion)) {
            runCatching { p.acknowledge() }
        }
    }

    private fun traiterPublication(p: Mqtt5Publish, deposantConnexion: String?): Boolean {
        try {
            val topic = p.topic.toString()
            val bytes = p.payloadAsBytes
            if (topic.startsWith("$prefix/presence/")) {
                val key = topic.removePrefix("$prefix/presence/")
                val presence = BusProtocol.parsePresence(bytes)
                synchronized(agents) { if (presence == null) agents.remove(key) else agents[key] = presence }
                updateIfRunning { it.copy(agents = synchronized(agents) { agents.values.sortedBy { a -> a.address } }) }
                return true
            }
            if (inboxFilters.none { Addressing.topicMatches(it, topic) }) return true
            var rejetCode: String? = null
            var rejetErreur: String? = null
            val baseConf = confiance
            val conf = confianceActive
            val now = clock.instant()
            val msg = BusProtocol.parseIncoming(
                me = me,
                topic = topic,
                payload = bytes,
                now = now,
                zone = zone,
                confiance = conf,
                deposantMtls = deposantConnexion,
                antiRejeu = if (boitePersistante != null) null else antiRejeu,
                onRejetEnveloppe = { e ->
                    if (rejetCode != "stockage_indisponible") {
                        rejetCode = e.code
                        rejetErreur = "Enveloppe rejetée (${e.code}) : ${e.message}"
                    }
                },
                estMessageEnvoyeRecemment = { id -> estMessageEnvoyeRecemment(id) },
                onRevocationsDePanneRecues = { textes, pannes ->
                    traiterLotRevocations(baseConf, conf, textes, pannes, now) { code, err ->
                        rejetCode = code
                        rejetErreur = err
                    }
                },
                onRevocationsRecues = { textes ->
                    traiterLotRevocations(baseConf, conf, textes, emptyList(), now) { code, err ->
                        rejetCode = code
                        rejetErreur = err
                    }
                },
                onPrisRecus = { cles ->
                    retirerMessagesPris(cles)
                },
            )
            if (msg == null) {
                if (rejetCode == "stockage_indisponible") {
                    declencherReconnexionStockage(rejetErreur ?: "stockage indisponible")
                    return false
                }
                if (rejetCode == "rejeu" && zone != null) {
                    EnveloppeMessage.extraireCleRejeuOuNull(bytes.toString(Charsets.UTF_8))?.let { publierPris(it) }
                }
                rejetErreur?.let { err -> updateIfRunning { it.copy(lastError = err) } }
                return true
            }
            val messageRecu: BusMessage = if (msg.avisRefus == null && zone != null && boitePersistante != null) {
                val expire = msg.expireEpochSec?.let { Instant.ofEpochSecond(it) }
                    ?: now.plusSeconds(EnveloppeMessage.DUREE_DEFAUT_S)
                try {
                    boitePersistante.enregistrerMessageEtRejeu(msg, expire, now).also {
                        // A117 : ne pas remettre le délai de reconnexion stockage à 5 s si les révocations échouent encore.
                        if (magasinRevocations?.aEcritureEnAttenteOuBloquee() != true) {
                            synchronized(closeLock) { storageRetryDelayS = STORAGE_RETRY_MIN_S }
                        }
                    }
                } catch (e: ErreurFederationProtocole) {
                    if (e.code == "stockage_indisponible") {
                        declencherReconnexionStockage("Enveloppe non enregistrée (${e.code}) : ${e.message}")
                        return false
                    }
                    if (e.code == "rejeu" && msg.organisation != null && msg.zoneOrigine != null) {
                        publierPris(RegistreAntiRejeu.cleRejeu(msg.organisation, msg.zoneOrigine, msg.id))
                    }
                    updateIfRunning { it.copy(lastError = "Enveloppe rejetée (${e.code}) : ${e.message}") }
                    return true
                }
            } else {
                msg.allegePourStockage()
            }
            synchronized(inbox) {
                if (messageRecu.avisRefus == null) {
                    val cleSeen = if (messageRecu.organisation != null && messageRecu.zoneOrigine != null) {
                        "${messageRecu.organisation}/${messageRecu.zoneOrigine}/${messageRecu.id}"
                    } else {
                        messageRecu.id
                    }
                    if (!seen.add(cleSeen)) {
                        if (zone != null && messageRecu.organisation != null && messageRecu.zoneOrigine != null) {
                            publierPris(cleSeen)
                        }
                        return true
                    }
                    if (seen.size > 2000) seen.remove(seen.first())
                }
                if (messageRecu.avisRefus == null && zone != null && boitePersistante != null) {
                    inbox.clear()
                    inbox.addAll(boitePersistante.messages())
                } else {
                    inbox.addFirst(messageRecu)
                    while (inbox.size > MAX_INBOX) inbox.removeLast()
                }
            }
            if (messageRecu.avisRefus == null && zone != null && messageRecu.organisation != null && messageRecu.zoneOrigine != null) {
                publierPris(RegistreAntiRejeu.cleRejeu(messageRecu.organisation, messageRecu.zoneOrigine, messageRecu.id))
            }
            messageRecu.avisRefus?.let { traiterAvisRefus(it) }
            val idsAttente = idsMessagesEnAttente()
            updateIfRunning {
                val nouveauStatutCle = when {
                    msg.avisRefus?.code == "cle_ordres_inconnue" -> StatutCleOrdresTelephone.EN_ATTENTE_ACCORD
                    msg.avisRefus?.code == "rejeu" &&
                        msg.avisRefus.id != null &&
                        estOrdreEnvoye(msg.avisRefus.id) &&
                        !estOrdreRefuseDefinitivement(msg.avisRefus.id) -> StatutCleOrdresTelephone.ACCEPTEE
                    else -> it.statutCleOrdres
                }
                it.copy(
                    inbox = synchronized(inbox) { inbox.toList() },
                    dernierAvisRefus = msg.avisRefus ?: it.dernierAvisRefus,
                    statutCleOrdres = nouveauStatutCle,
                    messagesEnAttenteIds = idsAttente,
                )
            }
            return true
        } catch (t: Throwable) {
            updateIfRunning { it.copy(lastError = "réception ignorée : ${t.message ?: t::class.java.simpleName}") }
            return true
        }
    }

    private fun traiterLotRevocations(
        baseConf: ConfianceLocale?,
        conf: ConfianceLocale?,
        textes: List<String>,
        pannes: List<PaireRevocationPanne>,
        now: Instant,
        onRejet: (String, String) -> Unit,
    ) {
        val b = baseConf ?: return
        val res = if (magasinRevocations != null) {
            magasinRevocations.recevoirLot(textes, b, now, pannes)
        } else {
            val j = Revocations.juger(conf ?: b, textes, now)
            val (confFinale, ecarteesPanne) = if (pannes.isEmpty()) {
                j.confiance to emptyMap()
            } else {
                RelaisPanne.appliquer(j.confiance, pannes, now)
            }
            val toutesEcartees = LinkedHashMap(j.ecartees)
            ecarteesPanne.forEach { (p, e) -> toutesEcartees[p.liste] = e }
            MagasinRevocations.ResultatLotRevocations(
                confiance = confFinale,
                retenues = j.retenues.values.toList(),
                ecartees = toutesEcartees,
            )
        }
        confianceActive = res.confiance
        val emis = magasinRevocations?.derniereEmission()
            ?: res.retenues.maxOfOrNull { it.emis }
        val silence = emis?.let { java.time.Duration.between(it, now) > Revocations.SILENCE_MAX }
        val emisTxt = emis?.let { LectureStricteProtocole.ecrireDateUtc(it) }
        val errEcartees = if (res.ecartees.isNotEmpty()) {
            val premiere = res.ecartees.values.first()
            val codes = res.ecartees.values.map { it.code }.distinct().joinToString(", ")
            "Enveloppe rejetée (${premiere.code}) : liste(s) de révocation écartée(s) ($codes) ; listes valides appliquées."
        } else {
            null
        }
        if (res.erreurEcriture != null) {
            onRejet("stockage_indisponible", listOfNotNull(res.erreurEcriture, errEcartees).joinToString(" ; "))
        } else if (res.retenues.isNotEmpty() && res.ecartees.isEmpty() && boitePersistante?.estBloquee() != true) {
            // A117 : ne remettre le délai à 5 s qu'après un lot entier réussi et sans stockage bloqué.
            synchronized(closeLock) { storageRetryDelayS = STORAGE_RETRY_MIN_S }
        }
        val nouvelAvertissementStockage = listOfNotNull(
            boitePersistante?.avertissementChargement,
            magasinRevocations?.avertissementChargement,
            registreOrdresIncertainsEffectif?.avertissementChargement,
        ).joinToString("\n").takeIf { it.isNotEmpty() }
        val revAbimeesActuelles = magasinRevocations?.fichierAbime == true
        if (emisTxt != null || errEcartees != null || !revAbimeesActuelles) {
            updateIfRunning { st ->
                val alerteLevee = st.revocationsAbimees && !revAbimeesActuelles
                val nouvelleErreur = when {
                    res.erreurEcriture != null -> st.lastError
                    errEcartees != null -> errEcartees
                    alerteLevee && st.lastError?.contains("révocations", ignoreCase = true) == true -> null
                    else -> st.lastError
                }
                st.copy(
                    derniereRevocation = emisTxt ?: st.derniereRevocation,
                    revocationSilencieuse = silence ?: st.revocationSilencieuse,
                    revocationsAbimees = revAbimeesActuelles,
                    avertissementStockage = nouvelAvertissementStockage,
                    lastError = nouvelleErreur,
                )
            }
        }
    }

    private fun publierPris(cle: String) {
        val c = current ?: return
        val topic = monteeTopic ?: return
        val charge = CanonicalJson.compact(linkedMapOf("v" to 1, "pris" to listOf(cle)))
        c.publishWith()
            .topic(topic)
            .payload(charge.toByteArray(Charsets.UTF_8))
            .qos(MqttQos.AT_LEAST_ONCE)
            .messageExpiryInterval(LectureStricteProtocole.DUREE_MAX_S)
            .send()
    }

    private fun retirerMessagesPris(cles: List<String>) {
        val now = clock.instant()
        var modifie = false
        var incertitudeModifiee = false
        synchronized(messagesEnAttente) {
            for (cle in cles) {
                val id = cle.substringAfterLast('/')
                if (id.isNotEmpty() && messagesEnAttente.remove(id) != null) {
                    modifie = true
                }
            }
        }
        synchronized(avisPassagersOrdresRecus) {
            for (cle in cles) {
                val id = cle.substringAfterLast('/')
                if (id.isNotEmpty()) avisPassagersOrdresRecus.remove(id)
            }
        }
        synchronized(ordresIncertains) {
            for (cle in cles) {
                val id = cle.substringAfterLast('/')
                if (id.isNotEmpty()) {
                    registreOrdresIncertainsEffectif?.retirer(id, now)
                    if (ordresIncertains.remove(id) != null) {
                        incertitudeModifiee = true
                    }
                }
            }
            if (ordresIncertains.entries.removeIf { !it.value.expireA.isAfter(now) }) {
                incertitudeModifiee = true
            }
        }
        var ordrePris = false
        for (cle in cles) {
            val id = cle.substringAfterLast('/')
            if (id.isNotEmpty() && estOrdreEnvoye(id) && !estOrdreRefuseDefinitivement(id)) {
                ordrePris = true
                break
            }
        }
        if (modifie) {
            persisterMessagesEnAttente(now)
        }
        if (modifie || incertitudeModifiee || ordrePris) {
            val ids = idsMessagesEnAttente()
            val enAttente = listeOrdresEnAttente(now)
            val nonConfirmes = listeOrdresNonConfirmes(now)
            updateIfRunning { st ->
                st.copy(
                    messagesEnAttenteIds = ids,
                    ordresEnAttente = enAttente,
                    ordresNonConfirmes = nonConfirmes,
                    statutCleOrdres = if (ordrePris) StatutCleOrdresTelephone.ACCEPTEE else st.statutCleOrdres,
                )
            }
        }
    }

    private fun updateIfRunning(f: (BusState) -> BusState) {
        val snapshot = synchronized(closeLock) {
            if (stopped) null else {
                state = f(state)
                state
            }
        } ?: return
        listener(snapshot)
    }

    private fun update(f: (BusState) -> BusState) {
        val snapshot = synchronized(closeLock) {
            state = f(state)
            state
        }
        listener(snapshot)
    }
}
