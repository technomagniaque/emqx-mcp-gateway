package ca.technomagniaque.agentbus.provisionnement

import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import androidx.work.BackoffPolicy
import androidx.work.Constraints
import androidx.work.CoroutineWorker
import androidx.work.ExistingPeriodicWorkPolicy
import androidx.work.ExistingWorkPolicy
import androidx.work.NetworkType
import androidx.work.OneTimeWorkRequestBuilder
import androidx.work.PeriodicWorkRequestBuilder
import androidx.work.WorkInfo
import androidx.work.WorkManager
import androidx.work.WorkerParameters
import ca.technomagniaque.agentbus.crypto.KeystoreManager
import ca.technomagniaque.agentbus.federation.MaZoneStore
import ca.technomagniaque.agentbus.federation.MagasinRevocations
import ca.technomagniaque.agentbus.ui.LogiqueInterface
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.io.File
import java.time.Duration
import java.time.Instant
import java.util.concurrent.TimeUnit

/**
 * Décision pure prise à l'issue d'un contrôle de renouvellement (testable sur JVM sans Android) :
 * - alerte si le certificat expire dans moins de 15 jours (`SEUIL_ALERTE`), ou sur refus définitif ;
 * - replanification en cas d'échec réseau ou de suspension (`identifiant_suspendu`).
 */
data class DecisionRenouvellement(
    val doitReessayer: Boolean,
    val alerteTitre: String? = null,
    val alerteMessage: String? = null,
    val supprimerTachePeriodique: Boolean = false,
) {
    companion object {
        val SEUIL_ALERTE: Duration = Duration.ofDays(15)

        fun evaluer(
            resultat: ResultatRenouvellement,
            expirationActuelle: Instant?,
            now: Instant,
        ): DecisionRenouvellement = when (resultat) {
            is ResultatRenouvellement.AJour -> DecisionRenouvellement(doitReessayer = false)
            is ResultatRenouvellement.Suspendu -> {
                val urgent = expirationActuelle != null && !expirationActuelle.isAfter(now.plus(SEUIL_ALERTE))
                if (urgent) {
                    DecisionRenouvellement(
                        doitReessayer = true,
                        alerteTitre = "Certificat AgentBus bientôt expiré",
                        alerteMessage = "Identifiant suspendu et certificat valable moins de 15 jours : ${resultat.erreur.texteComplet}",
                    )
                } else {
                    DecisionRenouvellement(doitReessayer = true)
                }
            }
            is ResultatRenouvellement.Refus -> {
                if (!resultat.estDefinitif) {
                    val urgent = expirationActuelle != null && !expirationActuelle.isAfter(now.plus(SEUIL_ALERTE))
                    DecisionRenouvellement(
                        doitReessayer = true,
                        alerteTitre = if (urgent) "Renouvellement AgentBus en retard" else null,
                        alerteMessage = if (urgent) "Votre certificat expire dans moins de 15 jours (${resultat.erreur.texteComplet})." else null,
                    )
                } else {
                    DecisionRenouvellement(
                        doitReessayer = false,
                        alerteTitre = "Renouvellement AgentBus refusé",
                        alerteMessage = resultat.erreur.texteComplet,
                        supprimerTachePeriodique = true,
                    )
                }
            }
        }
    }
}

/**
 * Planificateur standard Android s'appuyant sur Jetpack **WorkManager** :
 * - persiste ses tâches en base SQLite et survit automatiquement aux redémarrages ;
 * - exige `NetworkType.CONNECTED` et réessaie avec backoff exponentiel après une panne réseau ;
 * - programme à la fois une vérification périodique (12 h) et des réveils ciblés.
 */
class PlanificateurWorkManager(
    context: Context,
) : PlanificateurRenouvellement {

    private val appContext = context.applicationContext

    companion object {
        const val NOM_TRAVAIL_PERIODIQUE = "agentbus-renouvellement-periodique"
        const val NOM_TRAVAIL_PONCTUEL = "agentbus-renouvellement-ponctuel"
        private const val PREFS_RENOUVELLEMENT = "agentbus-renouvellement"
        private const val CLE_REFUS_DEFINITIF_NOTIFIE = "refus_definitif_notifie"
        private const val DELAI_RETENTATIVE_MIN_S = 60L

        private fun contraintesReseau(): Constraints =
            Constraints.Builder().setRequiredNetworkType(NetworkType.CONNECTED).build()
    }

    private fun prefs() = appContext.getSharedPreferences(PREFS_RENOUVELLEMENT, Context.MODE_PRIVATE)

    fun refusDefinitifDejaNotifie(): Boolean =
        prefs().getBoolean(CLE_REFUS_DEFINITIF_NOTIFIE, false)

    fun marquerRefusDefinitifNotifie(notifie: Boolean) {
        prefs().edit().putBoolean(CLE_REFUS_DEFINITIF_NOTIFIE, notifie).apply()
    }

    fun assurerTachePeriodique() {
        if (refusDefinitifDejaNotifie()) return
        val req = PeriodicWorkRequestBuilder<RenouvellementWorker>(12, TimeUnit.HOURS)
            .setConstraints(contraintesReseau())
            .setBackoffCriteria(BackoffPolicy.EXPONENTIAL, DELAI_RETENTATIVE_MIN_S, TimeUnit.SECONDS)
            .build()
        WorkManager.getInstance(appContext).enqueueUniquePeriodicWork(
            NOM_TRAVAIL_PERIODIQUE,
            ExistingPeriodicWorkPolicy.KEEP,
            req,
        )
    }

    override fun planifier(alias: String, declencherA: Instant) {
        assurerTachePeriodique()
        val wm = WorkManager.getInstance(appContext)
        // Un seul travail ponctuel pour toute la zone (A41) : ne jamais le remplacer pendant qu'il s'exécute,
        // sinon son propre Result.retry() est annulé par WorkManager.
        val existants = runCatching { wm.getWorkInfosForUniqueWork(NOM_TRAVAIL_PONCTUEL).get() }.getOrNull().orEmpty()
        if (existants.any { it.state == WorkInfo.State.RUNNING }) {
            return
        }
        val delaiMs = Duration.between(Instant.now(), declencherA).toMillis().coerceAtLeast(0L)
        val req = OneTimeWorkRequestBuilder<RenouvellementWorker>()
            .setInitialDelay(delaiMs, TimeUnit.MILLISECONDS)
            .setConstraints(contraintesReseau())
            .setBackoffCriteria(BackoffPolicy.EXPONENTIAL, DELAI_RETENTATIVE_MIN_S, TimeUnit.SECONDS)
            .build()
        wm.enqueueUniqueWork(
            NOM_TRAVAIL_PONCTUEL,
            ExistingWorkPolicy.REPLACE,
            req,
        )
    }

    override fun annuler(alias: String) {
        WorkManager.getInstance(appContext).cancelUniqueWork(NOM_TRAVAIL_PONCTUEL)
    }

    fun annulerTachePeriodique() {
        WorkManager.getInstance(appContext).cancelUniqueWork(NOM_TRAVAIL_PERIODIQUE)
    }

    fun annulerTout(aliasCles: List<String> = emptyList()) {
        val wm = WorkManager.getInstance(appContext)
        wm.cancelUniqueWork(NOM_TRAVAIL_PERIODIQUE)
        wm.cancelUniqueWork(NOM_TRAVAIL_PONCTUEL)
        marquerRefusDefinitifNotifie(false)
    }
}

/** Tâche de fond WorkManager effectuant le renouvellement mTLS silencieux (A39). */
class RenouvellementWorker(
    appContext: Context,
    params: WorkerParameters,
) : CoroutineWorker(appContext, params) {

    companion object {
        private const val CANAL_ALERTE = "agentbus-renouvellement"
        private const val NOTIF_ALERTE_ID = 42

        /** Point d'extension pour les essais Robolectric / work-testing (JVM sans AndroidKeyStore). */
        internal var fabriqueTest: ((Context) -> DependancesRenouvellement)? = null

        /** Charge la confiance locale enrichie des listes de révocations signées persistées sur disque. */
        internal fun chargerConfianceActive(
            context: Context,
            zone: ca.technomagniaque.agentbus.federation.MaZone,
        ): ca.technomagniaque.agentbus.federation.ConfianceLocale {
            val magasinRevocations = MagasinRevocations(File(context.filesDir, "agentbus-revocations.json"))
            return magasinRevocations.appliquerSur(zone.confianceLocale())
        }

        fun notifierAlerte(context: Context, titre: String, message: String) {
            val nm = context.getSystemService(NotificationManager::class.java) ?: return
            nm.createNotificationChannel(
                NotificationChannel(CANAL_ALERTE, "Renouvellement des certificats", NotificationManager.IMPORTANCE_HIGH)
            )
            val ouvrirApp = PendingIntent.getActivity(
                context,
                0,
                LogiqueInterface.intentionOuvertureApplication(context),
                PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
            )
            val notif = android.app.Notification.Builder(context, CANAL_ALERTE)
                .setSmallIcon(android.R.drawable.stat_notify_error)
                .setContentTitle(titre)
                .setContentText(message)
                .setStyle(android.app.Notification.BigTextStyle().bigText(message))
                .setContentIntent(ouvrirApp)
                .setAutoCancel(true)
                .build()
            nm.notify(NOTIF_ALERTE_ID, notif)
        }
    }

    internal data class DependancesRenouvellement(
        val zone: ca.technomagniaque.agentbus.federation.MaZone?,
        val expMin: Instant?,
        val res: ResultatRenouvellement,
    )

    override suspend fun doWork(): Result = withContext(Dispatchers.IO) {
        val planif = PlanificateurWorkManager(applicationContext)
        val deps = fabriqueTest?.invoke(applicationContext) ?: run {
            val store = MaZoneStore(applicationContext)
            val zone = try {
                store.charger()
            } catch (_: Exception) {
                return@withContext Result.failure()
            } ?: return@withContext Result.success()

            val km = KeystoreManager()
            val expTls = if (km.exists(zone.aliasCleTls)) km.certificateChain(zone.aliasCleTls).firstOrNull()?.notAfter?.toInstant() else null
            val expOrdres = if (km.exists(zone.aliasCleOrdres)) km.certificateChain(zone.aliasCleOrdres).firstOrNull()?.notAfter?.toInstant() else null
            val expMin = listOfNotNull(expTls, expOrdres).minOrNull()

            val res = if (!km.exists(zone.aliasCleTls) || !km.exists(zone.aliasCleOrdres)) {
                ResultatRenouvellement.Refus(
                    ErreursInscription.expliquer("cle_refusee", "clé matérielle absente du Keystore"),
                    "clé absente",
                    estDefinitif = true,
                )
            } else {
                val identite = runCatching { km.tlsIdentity(zone.aliasCleTls) }.getOrNull()
                val confianceResult = runCatching { chargerConfianceActive(applicationContext, zone) }
                val confianceActive = confianceResult.getOrNull()
                if (confianceActive == null) {
                    val e = confianceResult.exceptionOrNull()
                    ResultatRenouvellement.Refus(
                        ErreursInscription.expliquer(
                            "ac_invalide",
                            e?.message ?: e?.javaClass?.simpleName ?: "confiance illisible",
                        ),
                        "confiance ou révocations illisibles",
                    )
                } else {
                    val client = ClientInscription(
                        transport = ClientHttpsTls13(),
                        fournisseurClesParMachine = { machine -> AndroidFournisseurCles(applicationContext, machine, km) },
                        fournisseurAttestationParMachine = { AndroidAttestationAppareil(km) },
                        planificateur = planif,
                    )
                    client.renouvelerSiNecessaire(zone, identite, confianceActive)
                }
            }
            DependancesRenouvellement(zone, expMin, res)
        }
        val (zone, expMin, res) = deps
        if (zone == null) return@withContext Result.success()

        if (res is ResultatRenouvellement.AJour) {
            planif.marquerRefusDefinitifNotifie(false)
            planif.assurerTachePeriodique()
        }
        val decision = DecisionRenouvellement.evaluer(res, expMin, Instant.now())
        if (decision.supprimerTachePeriodique) {
            if (!planif.refusDefinitifDejaNotifie() && decision.alerteTitre != null && decision.alerteMessage != null) {
                planif.marquerRefusDefinitifNotifie(true)
                notifierAlerte(applicationContext, decision.alerteTitre, decision.alerteMessage)
            }
            planif.annulerTachePeriodique()
            return@withContext Result.failure()
        }
        if (decision.alerteTitre != null && decision.alerteMessage != null) {
            notifierAlerte(applicationContext, decision.alerteTitre, decision.alerteMessage)
        }
        when {
            decision.doitReessayer -> Result.retry()
            res is ResultatRenouvellement.Refus -> Result.failure()
            else -> Result.success()
        }
    }
}
