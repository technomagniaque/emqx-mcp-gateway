package ca.technomagniaque.agentbus.provisionnement

import android.app.NotificationManager
import android.content.Context
import androidx.test.core.app.ApplicationProvider
import androidx.work.Configuration
import androidx.work.ListenableWorker
import androidx.work.WorkInfo
import androidx.work.WorkManager
import androidx.work.testing.SynchronousExecutor
import androidx.work.testing.TestListenableWorkerBuilder
import androidx.work.testing.WorkManagerTestInitHelper
import ca.technomagniaque.agentbus.crypto.CertificateChainValidator
import ca.technomagniaque.agentbus.federation.AccesPasserelle
import ca.technomagniaque.agentbus.federation.CheminLien
import ca.technomagniaque.agentbus.federation.MaZone
import ca.technomagniaque.agentbus.federation.NiveauCriticite
import ca.technomagniaque.agentbus.federation.RattachementGroupe
import ca.technomagniaque.agentbus.federation.TypeClientZone
import ca.technomagniaque.agentbus.federation.TypeControleur
import ca.technomagniaque.agentbus.tls.TestPki
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.Shadows
import org.robolectric.annotation.Config
import java.time.Duration
import java.time.Instant
import java.util.concurrent.TimeUnit

/**
 * Essais WorkManager réels en JVM via Robolectric + `work-testing` (A41) :
 * - travail ponctuel unique pour la zone, jamais lancé en double ni auto-annulé pendant son exécution ;
 * - `Result.retry()` conservé en cas de suspension (`identifiant_suspendu`) et de panne réseau ;
 * - suppression de la tâche périodique + alerte unique sur refus définitif.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35])
class RenouvellementWorkManagerTest {

    private lateinit var context: Context
    private lateinit var workManager: WorkManager

    @Before
    fun setUp() {
        context = ApplicationProvider.getApplicationContext()
        val config = Configuration.Builder()
            .setExecutor(SynchronousExecutor())
            .build()
        WorkManagerTestInitHelper.initializeTestWorkManager(context, config)
        workManager = WorkManager.getInstance(context)
        PlanificateurWorkManager(context).annulerTout()
    }

    @After
    fun tearDown() {
        RenouvellementWorker.fabriqueTest = null
        PlanificateurWorkManager(context).annulerTout()
    }

    private fun zoneTest(now: Instant): MaZone {
        val pki = TestPki("CA WM", "Org WM")
        return MaZone(
            zoneId = "zone-wm",
            nomZone = "Zone WM",
            organisationId = "org-wm",
            nomOrganisation = "Org WM",
            caPem = CertificateChainValidator.toPem(listOf(pki.caCert)),
            caSha256 = CertificateChainValidator.sha256Certificat(pki.caCert),
            identiteMachine = "mob-wm",
            cnCertificat = "telephone-mob-wm",
            serveurInscriptionUrl = "https://gw.example:8443",
            typeClient = TypeClientZone.TELEPHONE,
            groupe = RattachementGroupe("principal", TypeControleur.PRINCIPAL, "claude@serveur-a"),
            criticite = NiveauCriticite.STANDARD,
            acces = listOf(AccesPasserelle("gw.example", 8883, CheminLien.WAN_SANS_VPN, 1)),
            aliasCleTls = "telephone-mob-wm-tls",
            aliasCleOrdres = "telephone-mob-wm-ordres",
            inscritLe = now.toString(),
            confianceJson = TestPki.confianceJsonPourTest("org-wm", "zone-wm", "claude@serveur-a", "standard", pki.caCert),
        )
    }

    @Test
    fun a41_travailPonctuelUniqueParZone_suspenduEtPanneReseauConserventRetry() {
        val now = Instant.now()
        val planif = PlanificateurWorkManager(context)
        val future = now.plus(Duration.ofDays(5))
        planif.planifier("telephone-mob-wm-tls", future)
        planif.planifier("telephone-mob-wm-ordres", future)

        val infos = workManager.getWorkInfosForUniqueWork(PlanificateurWorkManager.NOM_TRAVAIL_PONCTUEL)
            .get(5, TimeUnit.SECONDS)
        assertEquals("Un seul travail ponctuel doit exister pour la zone", 1, infos.size)
        assertEquals(WorkInfo.State.ENQUEUED, infos.first().state)

        // 1) Cas suspendu : exécution réelle dans WorkManager (avec délai et contrainte réseau satisfaits par TestDriver)
        // Si planifier() est appelé pendant que le travail ponctuel s'exécute, il ne doit pas s'auto-annuler (Result.retry() conservé)
        val zone = zoneTest(now)
        val nm = context.getSystemService(NotificationManager::class.java)
        val shadowNm = Shadows.shadowOf(nm)

        val entreeWorker = java.util.concurrent.CountDownLatch(1)
        RenouvellementWorker.fabriqueTest = { ctx ->
            PlanificateurWorkManager(ctx).planifier(zone.aliasCleTls, now.plus(Duration.ofHours(1)))
            entreeWorker.countDown()
            RenouvellementWorker.DependancesRenouvellement(
                zone = zone,
                expMin = now.plus(Duration.ofDays(10)),
                res = ResultatRenouvellement.Suspendu(ErreursInscription.expliquer("identifiant_suspendu")),
            )
        }
        val testDriver = WorkManagerTestInitHelper.getTestDriver(context)!!
        testDriver.setInitialDelayMet(infos.first().id)
        testDriver.setAllConstraintsMet(infos.first().id)
        assertTrue("Le worker devait démarrer", entreeWorker.await(5, TimeUnit.SECONDS))

        val deadline = System.currentTimeMillis() + 5_000L
        var infoApres: WorkInfo? = null
        while (System.currentTimeMillis() < deadline) {
            val liste = workManager.getWorkInfosForUniqueWork(PlanificateurWorkManager.NOM_TRAVAIL_PONCTUEL)
                .get(5, TimeUnit.SECONDS)
            val courant = liste.firstOrNull()
            if (courant != null && courant.state == WorkInfo.State.ENQUEUED && courant.runAttemptCount >= 1) {
                infoApres = courant
                break
            }
            assertFalse("Le travail ponctuel ne devait jamais être annulé : ${courant?.state}", courant?.state == WorkInfo.State.CANCELLED)
            Thread.sleep(20)
        }
        assertEquals("WorkManager doit garder le travail en ENQUEUED après Result.retry()", WorkInfo.State.ENQUEUED, infoApres?.state)
        assertEquals(1, infoApres?.runAttemptCount)
        assertEquals("Alerte attendue car < 15 jours", 1, shadowNm.allNotifications.size)

        // 2) Cas panne réseau -> Result.retry()
        RenouvellementWorker.fabriqueTest = { _ ->
            RenouvellementWorker.DependancesRenouvellement(
                zone = zone,
                expMin = now.plus(Duration.ofDays(25)),
                res = ResultatRenouvellement.Refus(ErreursInscription.expliquer("reseau_indisponible"), "coupure"),
            )
        }
        val workerReseau = TestListenableWorkerBuilder<RenouvellementWorker>(context).build()
        val resReseau = runBlocking { workerReseau.doWork() }
        assertEquals(ListenableWorker.Result.retry(), resReseau)
    }

    @Test
    fun a41_refusDefinitifSupprimeTachePeriodiqueEtNEmetsQuUneSeuleAlerte() {
        val now = Instant.now()
        val zone = zoneTest(now)
        val planif = PlanificateurWorkManager(context)
        planif.assurerTachePeriodique()

        val periodiquesAvant = workManager.getWorkInfosForUniqueWork(PlanificateurWorkManager.NOM_TRAVAIL_PERIODIQUE)
            .get(5, TimeUnit.SECONDS)
        assertEquals(1, periodiquesAvant.size)
        assertEquals(WorkInfo.State.ENQUEUED, periodiquesAvant.first().state)

        val nm = context.getSystemService(NotificationManager::class.java)
        val shadowNm = Shadows.shadowOf(nm)

        RenouvellementWorker.fabriqueTest = { _ ->
            RenouvellementWorker.DependancesRenouvellement(
                zone = zone,
                expMin = now.plus(Duration.ofDays(40)),
                res = ResultatRenouvellement.Refus(
                    ErreursInscription.expliquer("appareil_revoque"),
                    "révoqué",
                    estDefinitif = true,
                ),
            )
        }
        val w1 = TestListenableWorkerBuilder<RenouvellementWorker>(context).build()
        val r1 = runBlocking { w1.doWork() }
        assertEquals(ListenableWorker.Result.failure(), r1)
        assertEquals("Une première alerte claire doit être émise", 1, shadowNm.allNotifications.size)

        val periodiquesApres = workManager.getWorkInfosForUniqueWork(PlanificateurWorkManager.NOM_TRAVAIL_PERIODIQUE)
            .get(5, TimeUnit.SECONDS)
        assertEquals(WorkInfo.State.CANCELLED, periodiquesApres.first().state)

        // Réarmer ensuite sans réinitialisation ne relance ni la tâche ni une 2e alerte
        planif.assurerTachePeriodique()
        val periodiquesRe = workManager.getWorkInfosForUniqueWork(PlanificateurWorkManager.NOM_TRAVAIL_PERIODIQUE)
            .get(5, TimeUnit.SECONDS)
        assertEquals(WorkInfo.State.CANCELLED, periodiquesRe.first().state)
        val w2 = TestListenableWorkerBuilder<RenouvellementWorker>(context).build()
        runBlocking { w2.doWork() }
        assertEquals("Aucune deuxième alerte sur refus définitif déjà notifié", 1, shadowNm.allNotifications.size)
        assertTrue(planif.refusDefinitifDejaNotifie())
    }

    @Test
    fun a43_interceptionWifiHotelNeCoupePasRenouvellementEtAJourRemetFlagAZero() {
        val now = Instant.now()
        val zone = zoneTest(now)
        val planif = PlanificateurWorkManager(context)
        planif.assurerTachePeriodique()

        val nm = context.getSystemService(NotificationManager::class.java)
        val shadowNm = Shadows.shadowOf(nm)

        // 1) Interception Wi-Fi d'hôtel (ac_invalide, tls_refuse, reponse_trop_longue, requete_invalide) :
        // jamais définitif -> tâche périodique conservée et Result.retry() !
        for (codeInterception in listOf("ac_invalide", "tls_refuse", "reponse_trop_longue", "requete_invalide")) {
            RenouvellementWorker.fabriqueTest = { _ ->
                RenouvellementWorker.DependancesRenouvellement(
                    zone = zone,
                    expMin = now.plus(Duration.ofDays(30)),
                    res = ResultatRenouvellement.Refus(ErreursInscription.expliquer(codeInterception), "portail captif"),
                )
            }
            val w = TestListenableWorkerBuilder<RenouvellementWorker>(context).build()
            val res = runBlocking { w.doWork() }
            assertEquals("A43 ($codeInterception) : une interception ne doit jamais être définitive", ListenableWorker.Result.retry(), res)
            assertFalse(planif.refusDefinitifDejaNotifie())
            val periodiques = workManager.getWorkInfosForUniqueWork(PlanificateurWorkManager.NOM_TRAVAIL_PERIODIQUE)
                .get(5, TimeUnit.SECONDS)
            assertEquals(WorkInfo.State.ENQUEUED, periodiques.first().state)
        }
        assertEquals("Au-dessus de 15 jours, pas d'alerte sur interception temporaire", 0, shadowNm.allNotifications.size)

        // 2) Même interception à moins de 15 jours -> alerte mais tâche périodique conservée et retry !
        RenouvellementWorker.fabriqueTest = { _ ->
            RenouvellementWorker.DependancesRenouvellement(
                zone = zone,
                expMin = now.plus(Duration.ofDays(10)),
                res = ResultatRenouvellement.Refus(ErreursInscription.expliquer("ac_invalide"), "portail captif"),
            )
        }
        val wUrgent = TestListenableWorkerBuilder<RenouvellementWorker>(context).build()
        assertEquals(ListenableWorker.Result.retry(), runBlocking { wUrgent.doWork() })
        assertEquals(1, shadowNm.allNotifications.size)
        assertFalse(planif.refusDefinitifDejaNotifie())

        // 3) Si refusDefinitifNotifie avait été armé, un renouvellement AJour le remet à false
        planif.marquerRefusDefinitifNotifie(true)
        RenouvellementWorker.fabriqueTest = { _ ->
            RenouvellementWorker.DependancesRenouvellement(
                zone = zone,
                expMin = now.plus(Duration.ofDays(89)),
                res = ResultatRenouvellement.AJour(now.plus(Duration.ofDays(89)), renouvele = true),
            )
        }
        val wOk = TestListenableWorkerBuilder<RenouvellementWorker>(context).build()
        assertEquals(ListenableWorker.Result.success(), runBlocking { wOk.doWork() })
        assertFalse("A43 : un certificat constaté à jour ou renouvelé doit remettre refus_definitif_notifie à faux", planif.refusDefinitifDejaNotifie())
    }
}
