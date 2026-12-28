package ca.technomagniaque.agentbus.mqtt

import android.content.Intent
import android.content.pm.PackageManager
import androidx.work.testing.WorkManagerTestInitHelper
import ca.technomagniaque.agentbus.crypto.CertificateChainValidator
import ca.technomagniaque.agentbus.federation.AccesPasserelle
import ca.technomagniaque.agentbus.federation.MaZone
import ca.technomagniaque.agentbus.federation.MaZoneStore
import ca.technomagniaque.agentbus.federation.NiveauCriticite
import ca.technomagniaque.agentbus.federation.RattachementGroupe
import ca.technomagniaque.agentbus.federation.TypeControleur
import ca.technomagniaque.agentbus.tls.TestPki
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.Shadows
import org.robolectric.annotation.Config
import java.time.Instant

/**
 * Vérifie l'étape 9 : au démarrage (`BOOT_COMPLETED`), le service MQTT est relancé si une zone
 * est jointe, et rien n'est lancé si aucune zone n'est configurée.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35])
class DemarrageReceiverTest {

    @Before
    fun initWorkManager() {
        WorkManagerTestInitHelper.initializeTestWorkManager(RuntimeEnvironment.getApplication())
    }

    private fun creerZone(): MaZone {
        val caApp = TestPki("CA App", "Org A")
        val caHl = TestPki("CA HL", "Org A")
        return MaZone(
            zoneId = "zone-a",
            nomZone = "Zone A",
            organisationId = "organisation-a",
            nomOrganisation = "Org A",
            caPem = CertificateChainValidator.toPem(listOf(caApp.caCert)),
            caSha256 = CertificateChainValidator.sha256Certificat(caApp.caCert),
            identiteMachine = "mob-1",
            serveurInscriptionUrl = "https://join.exemple.org:8443",
            groupe = RattachementGroupe("principal", TypeControleur.PRINCIPAL, "claude@serveur-a"),
            criticite = NiveauCriticite.STANDARD,
            acces = listOf(AccesPasserelle("gw.exemple.org", 8883)),
            inscritLe = Instant.now().toString(),
            confianceJson = TestPki.confianceJsonPourTest("organisation-a", "zone-a", "claude@serveur-a", "standard", caApp.caCert, caHl.caCert),
        )
    }

    @Test
    fun recepteurDeDemarrageExisteEtRelanceUniquementSiZoneJointe() {
        val app = RuntimeEnvironment.getApplication()
        val pm = app.packageManager
        val bootIntent = Intent(Intent.ACTION_BOOT_COMPLETED).setPackage(app.packageName)
        val receivers = pm.queryBroadcastReceivers(bootIntent, PackageManager.GET_RESOLVED_FILTER)
            .filter { it.activityInfo.packageName == app.packageName && it.activityInfo.name.contains("agentbus") }
        assertTrue(
            "un récepteur AgentBus pour BOOT_COMPLETED doit être déclaré dans le manifeste",
            receivers.isNotEmpty(),
        )

        val receiverClass = Class.forName(receivers.first().activityInfo.name)
        val receiver = receiverClass.getDeclaredConstructor().newInstance() as android.content.BroadcastReceiver

        // 1) Aucune zone configurée : ne lance aucun service
        Shadows.shadowOf(app).clearStartedServices()
        receiver.onReceive(app, Intent(Intent.ACTION_BOOT_COMPLETED))
        assertNull("aucun service ne doit être démarré sans zone jointe", Shadows.shadowOf(app).nextStartedService)

        // 2) Zone configurée : démarre BusService une seule fois
        MaZoneStore(app).enregistrerNouvelleZone(creerZone())
        receiver.onReceive(app, Intent(Intent.ACTION_BOOT_COMPLETED))
        val started = Shadows.shadowOf(app).nextStartedService
        assertNotNull("BusService doit être demandé au redémarrage si une zone est jointe", started)
        assertEquals(BusService::class.java.name, started!!.component?.className)
        assertNull("le service ne doit être demandé qu'une seule fois", Shadows.shadowOf(app).nextStartedService)
    }
}
