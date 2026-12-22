package ca.technomagniaque.agentbus.mqtt

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.os.Handler
import android.os.IBinder
import android.os.Looper
import android.util.Log
import ca.technomagniaque.agentbus.R
import ca.technomagniaque.agentbus.bus.Address
import ca.technomagniaque.agentbus.bus.BusProtocol
import ca.technomagniaque.agentbus.federation.MaZoneStore
import ca.technomagniaque.agentbus.ui.MainActivity
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import java.security.SecureRandom
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit

/**
 * Service de premier plan (`remoteMessaging`) qui maintient la connexion MQTT de la zone inscrite.
 * Ne démarre aucune connexion tant qu'aucune zone n'est jointe.
 */
class BusService : Service() {

    companion object {
        private const val CHANNEL_ID = "agentbus"
        private const val NOTIF_ID = 1
        private const val PREFS = "agentbus"
        private const val KEY_INSTANCE = "instance"
        const val LOG_TAG = "AgentBusTls"

        private val _state = MutableStateFlow(BusState())
        val state: StateFlow<BusState> = _state.asStateFlow()

        @Volatile private var client: BusClient? = null
        @Volatile private var actif = false
        @Volatile private var arretReussi = true
        @Volatile private var latchArret: CountDownLatch? = null
        @Volatile private var fermetureEnCours: Thread? = null

        fun start(context: Context) {
            context.startForegroundService(Intent(context, BusService::class.java))
        }

        fun stop(context: Context) {
            context.stopService(Intent(context, BusService::class.java))
        }

        /** Attend l'arrêt réel du service (fermeture MQTT hors fil principal), puis remet l'état à zéro (A21, A29). */
        fun stopAndWait(context: Context, timeoutMs: Long = 5_000L): Boolean {
            val latch = latchArret
            val etaitActif = actif
            val enCours = fermetureEnCours
            context.stopService(Intent(context, BusService::class.java))
            val acheve = when {
                etaitActif && latch != null -> latch.await(timeoutMs, TimeUnit.MILLISECONDS)
                enCours != null && enCours.isAlive -> {
                    enCours.join(timeoutMs)
                    !enCours.isAlive
                }
                else -> {
                    reinitialiserEtat()
                    return true
                }
            }
            val ok = acheve && arretReussi
            if (ok) {
                latchArret = null
                fermetureEnCours = null
                reinitialiserEtat()
            }
            return ok
        }

        fun reinitialiserEtat() {
            _state.value = etatSurArret(_state.value)
        }

        fun send(to: String, text: String): Boolean {
            val c = client ?: return false
            c.send(to, text)
            return true
        }

        fun address(): Address? = client?.address

        fun sendSignedOrder(payload: Map<String, Any?>, onDone: (String?) -> Unit): Boolean {
            val c = client ?: return false
            c.sendSignedOrder(payload, onDone)
            return true
        }

        fun reselect() {
            client?.onNetworkChanged()
        }

        fun effacerInstance(context: Context) {
            context.getSharedPreferences(PREFS, Context.MODE_PRIVATE).edit().clear().commit()
        }

        /** Remet l'état à zéro à l'arrêt du service (messages et agents compris, A21). */
        internal fun etatSurArret(@Suppress("UNUSED_PARAMETER") courant: BusState): BusState = BusState()

        /**
         * Ferme le client MQTT hors du fil principal et n'annonce l'arrêt (`BusState()`) que s'il est réel (A29).
         */
        internal fun declencherDestruction(
            courant: MutableStateFlow<BusState>,
            fermerClient: () -> Boolean,
            surTermine: (Boolean) -> Unit,
        ): Thread {
            val thread = Thread({
                val arretReel = runCatching { fermerClient() }.getOrDefault(false)
                if (arretReel) {
                    courant.value = etatSurArret(courant.value)
                } else {
                    courant.value = courant.value.copy(
                        lastError = "arrêt du client MQTT incomplet (dépassement du délai)"
                    )
                }
                surTermine(arretReel)
            }, "agentbus-arret")
            thread.isDaemon = true
            thread.start()
            return thread
        }

        fun instanceId(context: Context): String {
            val prefs = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
            prefs.getString(KEY_INSTANCE, null)?.let { return it }
            val bytes = ByteArray(3).also { SecureRandom().nextBytes(it) }
            val id = bytes.joinToString("") { "%02x".format(it) }
            prefs.edit().putString(KEY_INSTANCE, id).apply()
            return id
        }
    }

    private val handler = Handler(Looper.getMainLooper())
    private var unwatchNetwork: (() -> Unit)? = null
    private val refresh = object : Runnable {
        override fun run() {
            client?.publishPresence("en ligne")
            handler.postDelayed(this, BusProtocol.PRESENCE_REFRESH_SEC * 1000)
        }
    }

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onCreate() {
        super.onCreate()
        val nm = getSystemService(NotificationManager::class.java)
        nm.createNotificationChannel(
            NotificationChannel(CHANNEL_ID, getString(R.string.notif_channel_name), NotificationManager.IMPORTANCE_LOW)
        )
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (!actif || latchArret == null || latchArret?.count == 0L) {
            latchArret = CountDownLatch(1)
        }
        actif = true
        arretReussi = false
        startForeground(
            NOTIF_ID,
            notification(getString(R.string.notif_connecting)),
            ServiceInfo.FOREGROUND_SERVICE_TYPE_REMOTE_MESSAGING,
        )
        val zone = runCatching { MaZoneStore(this).charger() }.getOrNull()
        if (zone == null) {
            _state.value = BusState(connection = "aucune zone configurée")
            stopSelf()
            return START_NOT_STICKY
        }
        if (client == null) {
            val endpoints = NetworkEndpoints(this)
            val c = BusClient(
                ca = zone.caCertificate(),
                identiteMachine = zone.identiteMachine,
                instance = instanceId(this),
                listener = { s -> onState(s) },
                candidates = endpoints::candidates,
                internet = { endpoints.internet(zone) },
                log = { Log.i(LOG_TAG, it) },
                resolver = endpoints.resolver(),
            )
            client = c
            c.connect()
            unwatchNetwork = endpoints.watch { c.onNetworkChanged() }
            handler.postDelayed(refresh, BusProtocol.PRESENCE_REFRESH_SEC * 1000)
        }
        return START_STICKY
    }

    private fun onState(s: BusState) {
        val previous = _state.value.connection
        _state.value = s
        if (previous != s.connection) {
            val text = when (s.connection) {
                "connecté" -> getString(R.string.notif_connected)
                "reconnexion…" -> getString(R.string.notif_connecting)
                else -> if (s.connection.startsWith("connexion")) getString(R.string.notif_connecting)
                    else getString(R.string.notif_disconnected)
            }.let { if (s.connection == "connecté" && s.endpoint.isNotEmpty()) "$it — ${s.endpoint}" else it }
            getSystemService(NotificationManager::class.java).notify(NOTIF_ID, notification(text))
        }
    }

    private fun notification(text: String): Notification {
        val open = PendingIntent.getActivity(
            this, 0, Intent(this, MainActivity::class.java), PendingIntent.FLAG_IMMUTABLE
        )
        return Notification.Builder(this, CHANNEL_ID)
            .setSmallIcon(android.R.drawable.stat_notify_sync)
            .setContentTitle(getString(R.string.app_name))
            .setContentText(text)
            .setContentIntent(open)
            .setOngoing(true)
            .build()
    }

    override fun onDestroy() {
        handler.removeCallbacks(refresh)
        unwatchNetwork?.invoke()
        unwatchNetwork = null
        val cible = client
        client = null
        val latch = latchArret
        actif = false
        arretReussi = false
        fermetureEnCours = declencherDestruction(
            courant = _state,
            fermerClient = { cible?.disconnectAndWait(3_000L) ?: true },
            surTermine = { ok ->
                arretReussi = ok
                latch?.countDown()
            },
        )
        super.onDestroy()
    }
}
