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
import ca.technomagniaque.agentbus.crypto.KeystoreManager
import ca.technomagniaque.agentbus.federation.MaZoneStore
import ca.technomagniaque.agentbus.federation.MagasinRevocations
import ca.technomagniaque.agentbus.federation.RegistreMessagesAttente
import ca.technomagniaque.agentbus.federation.RegistreOrdresIncertains
import ca.technomagniaque.agentbus.federation.RegistreOrdresSuivis
import ca.technomagniaque.agentbus.federation.RegistreAntiRejeu
import ca.technomagniaque.agentbus.provisionnement.PlanificateurWorkManager
import ca.technomagniaque.agentbus.ui.LogiqueInterface
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import java.security.SecureRandom
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicLong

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

        private val generationCourante = AtomicLong(0L)
        @Volatile private var client: BusClient? = null
        @Volatile private var actif = false
        @Volatile private var arretReussi = true
        @Volatile private var latchArret: CountDownLatch? = null
        @Volatile private var fermetureEnCours: Thread? = null
        @Volatile private var clientNonFerme: (() -> Boolean)? = null

        fun start(context: Context) {
            context.startForegroundService(Intent(context, BusService::class.java))
        }

        fun stop(context: Context) {
            context.stopService(Intent(context, BusService::class.java))
        }

        /**
         * Attend l'arrêt réel du service (fermeture MQTT hors fil principal) et retente la fermeture
         * de tout ancien client non encore prouvé fermé avant de remettre l'état à zéro (A21, A29, A31, A32a).
         */
        fun stopAndWait(context: Context, timeoutMs: Long = 5_000L): Boolean =
            arreterAvecLatch(timeoutMs) {
                context.stopService(Intent(context, BusService::class.java))
            }

        fun reinitialiserEtat() {
            _state.value = etatSurArret(_state.value)
        }

        fun send(to: String, text: String, zoneCible: String? = null, sujet: String? = null, fil: String? = null): Boolean {
            val c = client ?: return false
            return c.send(to, text, thread = fil, zoneCible = zoneCible, sujet = sujet)
        }

        fun effacerRegistreAntiRejeu(context: Context): Boolean {
            val ancien = java.io.File(context.filesDir, "agentbus-rejeu.tsv")
            val boite = java.io.File(context.filesDir, "agentbus-boite-et-rejeu.json")
            val okAncien = !ancien.exists() || ancien.delete()
            val okBoite = ca.technomagniaque.agentbus.federation.BoiteEtAntiRejeu.effacerFichiers(boite)
            return okAncien && okBoite
        }

        fun effacerRevocations(context: Context): Boolean =
            MagasinRevocations.effacerFichiers(java.io.File(context.filesDir, "agentbus-revocations.json"))

        fun effacerOrdresIncertains(context: Context): Boolean {
            val okIncertains = RegistreOrdresIncertains.effacerFichiers(
                java.io.File(context.filesDir, "agentbus-ordres-incertains.json"),
            )
            val okSuivis = RegistreOrdresSuivis.effacerFichiers(
                java.io.File(context.filesDir, "agentbus-ordres-suivis.json"),
            )
            return okIncertains && okSuivis
        }

        fun effacerMessagesEnAttente(context: Context): Boolean =
            RegistreMessagesAttente.effacerFichiers(
                java.io.File(context.filesDir, "agentbus-messages-attente.json"),
            )

        fun address(): Address? = client?.address

        fun sendSignedOrder(payload: Map<String, Any?>, onDone: (String?) -> Unit): Boolean {
            val c = client ?: return false
            c.sendSignedOrder(payload, onDone)
            return true
        }

        fun aOrdreEnIncertitude(): Boolean =
            client?.aOrdreEnIncertitude() ?: (_state.value.aOrdreNonConfirme() || _state.value.ordreEnAttenteActif() != null)

        fun ordreEnAttenteActif(): OrdreEnAttente? =
            client?.ordreEnAttenteActif() ?: _state.value.ordreEnAttenteActif()

        fun abandonnerOrdreEnAttente(id: String): Boolean =
            client?.abandonnerOrdreEnAttente(id) ?: false

        fun reselect() {
            client?.onNetworkChanged()
        }

        fun effacerInstance(context: Context): Boolean =
            context.getSharedPreferences(PREFS, Context.MODE_PRIVATE).edit().clear().commit()

        internal fun appliquerEtatService(
            gen: Long,
            s: BusState,
            notifier: (String) -> Unit,
        ) {
            if (gen != generationCourante.get()) return
            val previous = _state.value.connection
            _state.value = s
            if (actif && gen == generationCourante.get() && previous != s.connection) {
                notifier(s.connection)
            }
        }

        internal fun appliquerEtatService(
            s: BusState,
            notifier: (String) -> Unit,
        ) = appliquerEtatService(generationCourante.get(), s, notifier)

        internal fun preparerSessionPourTest(cible: BusClient?, latch: CountDownLatch = CountDownLatch(1)): Long {
            val gen = generationCourante.incrementAndGet()
            client = cible
            latchArret = latch
            actif = true
            arretReussi = false
            fermetureEnCours = null
            return gen
        }

        internal fun arreterAvecLatch(
            timeoutMs: Long = 5_000L,
            declencherStopSysteme: () -> Unit,
        ): Boolean {
            val genAttendue = generationCourante.get()
            val latch = latchArret
            val etaitActif = actif
            val enCours = fermetureEnCours
            declencherStopSysteme()
            val destructionLancee = etaitActif || (enCours != null && enCours.isAlive)
            val acheve = when {
                etaitActif && latch != null -> latch.await(timeoutMs, TimeUnit.MILLISECONDS)
                enCours != null && enCours.isAlive -> {
                    enCours.join(timeoutMs)
                    !enCours.isAlive
                }
                else -> true
            }
            if (!acheve) return false

            // S'il reste un ancien client dont la fermeture avait échoué précédemment, on la retente
            // lors d'un nouvel appel (sans doubler la tentative que vient d'exécuter onDestroy).
            val reliquat = clientNonFerme
            if (!destructionLancee && reliquat != null) {
                val okReliquat = runCatching { reliquat() }.getOrDefault(false)
                if (!okReliquat) return false
                clientNonFerme = null
                if (genAttendue == generationCourante.get()) {
                    arretReussi = true
                }
            }

            if (!arretReussi || clientNonFerme != null) return false
            if (genAttendue == generationCourante.get()) {
                latchArret = null
                fermetureEnCours = null
                reinitialiserEtat()
            }
            return true
        }

        internal fun declencherDestructionPourTest(
            fermerClient: () -> Boolean,
        ) {
            val gen = generationCourante.get()
            val latch = latchArret
            actif = false
            arretReussi = false
            fermetureEnCours = declencherDestruction(
                gen = gen,
                courant = _state,
                fermerClient = fermerClient,
                estGenerationActive = { g -> g == generationCourante.get() },
                surTermine = { g, ok ->
                    if (g == generationCourante.get()) {
                        arretReussi = ok
                    }
                    latch?.countDown()
                },
            )
        }

        /** Remet l'état à zéro à l'arrêt du service (messages et agents compris, A21). */
        internal fun etatSurArret(@Suppress("UNUSED_PARAMETER") courant: BusState): BusState = BusState()

        /**
         * Ferme le client MQTT hors du fil principal, n'annonce l'arrêt (`BusState()`) que s'il est réel
         * et pour sa propre génération (A29, A31), et conserve une référence tant que la fermeture échoue (A32a).
         */
        internal fun declencherDestruction(
            gen: Long,
            courant: MutableStateFlow<BusState>,
            fermerClient: () -> Boolean,
            estGenerationActive: (Long) -> Boolean,
            surTermine: (Long, Boolean) -> Unit,
        ): Thread {
            val thread = Thread({
                val arretReel = runCatching { fermerClient() }.getOrDefault(false)
                if (arretReel) {
                    if (clientNonFerme === fermerClient) clientNonFerme = null
                    if (estGenerationActive(gen)) {
                        courant.value = etatSurArret(courant.value)
                    }
                } else {
                    clientNonFerme = fermerClient
                    if (estGenerationActive(gen)) {
                        courant.value = courant.value.copy(
                            lastError = "arrêt du client MQTT incomplet (dépassement du délai)"
                        )
                    }
                }
                surTermine(gen, arretReel)
            }, "agentbus-arret")
            thread.isDaemon = true
            thread.start()
            return thread
        }

        internal fun declencherDestruction(
            courant: MutableStateFlow<BusState>,
            fermerClient: () -> Boolean,
            surTermine: (Boolean) -> Unit,
        ): Thread = declencherDestruction(
            gen = generationCourante.get(),
            courant = courant,
            fermerClient = fermerClient,
            estGenerationActive = { true },
            surTermine = { _, ok -> surTermine(ok) },
        )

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
        val gen = if (!actif) generationCourante.incrementAndGet() else generationCourante.get()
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
        PlanificateurWorkManager(applicationContext).assurerTachePeriodique()
        if (client == null) {
            val endpoints = NetworkEndpoints(this)
            val boiteEtRejeu = ca.technomagniaque.agentbus.federation.BoiteEtAntiRejeu(
                fichierDisque = java.io.File(filesDir, "agentbus-boite-et-rejeu.json"),
                chargerAsynchrone = true,
            )
            val magasinRevocations = MagasinRevocations(
                fichier = java.io.File(filesDir, "agentbus-revocations.json"),
                chargerAsynchrone = true,
            )
            val registreOrdresIncertains = RegistreOrdresIncertains(java.io.File(filesDir, "agentbus-ordres-incertains.json"))
            val registreOrdresSuivis = RegistreOrdresSuivis(java.io.File(filesDir, "agentbus-ordres-suivis.json"))
            val registreMessagesAttente = RegistreMessagesAttente(java.io.File(filesDir, "agentbus-messages-attente.json"))
            val c = BusClient(
                ca = zone.caCertificate(),
                identiteMachine = zone.identiteMachine,
                instance = instanceId(this),
                listener = { s -> onState(gen, s) },
                candidates = endpoints::candidates,
                internet = { endpoints.internet(zone) },
                log = { Log.i(LOG_TAG, it) },
                resolver = endpoints.resolver(),
                zone = zone,
                signataireTls = {
                    val km = KeystoreManager()
                    km.certificateChain(zone.aliasCleTls).firstOrNull()?.let { cert ->
                        cert to km.signature(zone.aliasCleTls)
                    }
                },
                antiRejeu = boiteEtRejeu.registre,
                magasinRevocations = magasinRevocations,
                boitePersistante = boiteEtRejeu,
                registreOrdresIncertains = registreOrdresIncertains,
                registreOrdresSuivis = registreOrdresSuivis,
                registreMessagesAttente = registreMessagesAttente,
            )
            client = c
            onState(gen, c.etatActuel())
            c.connect()
            unwatchNetwork = endpoints.watch { c.onNetworkChanged() }
            handler.postDelayed(refresh, BusProtocol.PRESENCE_REFRESH_SEC * 1000)
        }
        return START_STICKY
    }

    private fun onState(gen: Long, s: BusState) {
        appliquerEtatService(gen, s) { conn ->
            val text = when (conn) {
                "connecté" -> getString(R.string.notif_connected)
                "reconnexion…" -> getString(R.string.notif_connecting)
                else -> if (conn.startsWith("connexion") || conn.startsWith("reconnexion")) getString(R.string.notif_connecting)
                    else getString(R.string.notif_disconnected)
            }.let { if (conn == "connecté" && s.endpoint.isNotEmpty()) "$it — ${s.endpoint}" else it }
            getSystemService(NotificationManager::class.java).notify(NOTIF_ID, notification(text))
        }
    }

    private fun notification(text: String): Notification {
        val open = PendingIntent.getActivity(
            this,
            0,
            LogiqueInterface.intentionOuvertureApplication(this),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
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
        val gen = generationCourante.get()
        val cible = client
        client = null
        val latch = latchArret
        actif = false
        arretReussi = false
        val fermerClient: () -> Boolean = { cible?.disconnectAndWait(3_000L) ?: true }
        fermetureEnCours = declencherDestruction(
            gen = gen,
            courant = _state,
            fermerClient = fermerClient,
            estGenerationActive = { g -> g == generationCourante.get() },
            surTermine = { g, ok ->
                if (g == generationCourante.get()) {
                    arretReussi = ok
                }
                latch?.countDown()
            },
        )
        super.onDestroy()
    }
}
