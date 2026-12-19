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
import ca.technomagniaque.agentbus.ui.MainActivity
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import java.security.SecureRandom
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import javax.net.ssl.HttpsURLConnection

/**
 * Service de premier plan (`remoteMessaging`) qui garde la connexion MQTT ouverte, avec une
 * notification permanente « bus MQTT connecté ». L'interface lit [state] et envoie par [send].
 */
class BusService : Service() {

    companion object {
        private const val CHANNEL_ID = "agentbus"
        private const val NOTIF_ID = 1
        private const val PREFS = "agentbus"
        private const val KEY_INSTANCE = "instance"
        /** Journal logcat : choix du point d'accès, groupe TLS négocié, échecs. */
        const val LOG_TAG = "AgentBusTls"

        private val _state = MutableStateFlow(BusState())
        val state: StateFlow<BusState> = _state.asStateFlow()

        @Volatile private var client: BusClient? = null

        fun start(context: Context) {
            context.startForegroundService(Intent(context, BusService::class.java))
        }

        fun stop(context: Context) {
            context.stopService(Intent(context, BusService::class.java))
        }

        /** Envoi depuis l'interface ; faux si le service n'est pas démarré. */
        fun send(to: String, text: String): Boolean {
            val c = client ?: return false
            c.send(to, text)
            return true
        }

        /** Adresse de l'instance connectée, ou `null` si le service n'est pas démarré. */
        fun address(): Address? = client?.address

        /** Publie un ordre signé ; faux si le service n'est pas démarré. */
        fun sendSignedOrder(payload: Map<String, Any?>, onDone: (String?) -> Unit): Boolean {
            val c = client ?: return false
            c.sendSignedOrder(payload, onDone)
            return true
        }

        /** Nouvelle sélection du point d'accès (après import d'un certificat ou d'un mot de passe). */
        fun reselect() {
            client?.onNetworkChanged()
        }

        /** Instance stable (6 caractères hexadécimaux), tirée une fois puis gardée. */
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
        startForeground(NOTIF_ID, notification(getString(R.string.notif_connecting)),
            ServiceInfo.FOREGROUND_SERVICE_TYPE_REMOTE_MESSAGING)
        if (client == null) {
            val endpoints = NetworkEndpoints(this)
            val ca = resources.openRawResource(R.raw.homelab_ca).use {
                CertificateFactory.getInstance("X.509").generateCertificate(it) as X509Certificate
            }
            val c = BusClient(
                ca = ca,
                instance = instanceId(this),
                listener = { s -> onState(s) },
                candidates = endpoints::candidates,
                internet = endpoints::internet,
                lanHostnameVerifier = HttpsURLConnection.getDefaultHostnameVerifier(),
                log = { Log.i(LOG_TAG, it) },
                resolver = endpoints.resolver(),
                devLegacyLanEnabled = EndpointSelector.DEV_LEGACY_LAN_ENABLED,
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
        client?.disconnect()
        client = null
        _state.value = _state.value.copy(connection = "déconnecté")
        super.onDestroy()
    }
}
