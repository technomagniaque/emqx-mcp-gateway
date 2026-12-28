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
 * A76 : après mise à jour de l'application (ACTION_MY_PACKAGE_REPLACED), `DemarrageReceiver`
 * relance `BusService` si et seulement si une zone est configurée.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35])
class DemarrageApresMiseAJourA76Test {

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
            identiteMachine = "mob-a76",
            serveurInscriptionUrl = "https://join.exemple.org:8443",
            groupe = RattachementGroupe("principal", TypeControleur.PRINCIPAL, "claude@serveur-a"),
            criticite = NiveauCriticite.STANDARD,
            acces = listOf(AccesPasserelle("gw.exemple.org", 8883)),
            inscritLe = Instant.now().toString(),
            confianceJson = TestPki.confianceJsonPourTest("organisation-a", "zone-a", "claude@serveur-a", "standard", caApp.caCert, caHl.caCert),
        )
    }

    @Test
    fun recepteurRelanceServiceApresMyPackageReplacedSiZoneJointe() {
        val app = RuntimeEnvironment.getApplication()
        val pm = app.packageManager
        val majIntent = Intent(Intent.ACTION_MY_PACKAGE_REPLACED).setPackage(app.packageName)
        val receivers = pm.queryBroadcastReceivers(majIntent, PackageManager.GET_RESOLVED_FILTER)
            .filter { it.activityInfo.packageName == app.packageName && it.activityInfo.name.contains("agentbus") }
        assertTrue(
            "A76 : DemarrageReceiver doit écouter ACTION_MY_PACKAGE_REPLACED dans le manifeste",
            receivers.isNotEmpty(),
        )

        val receiver = DemarrageReceiver()

        // 1) Aucune zone configurée -> aucun service
        Shadows.shadowOf(app).clearStartedServices()
        receiver.onReceive(app, Intent(Intent.ACTION_MY_PACKAGE_REPLACED))
        assertNull("aucun service ne doit être démarré sans zone jointe", Shadows.shadowOf(app).nextStartedService)

        // 2) Zone configurée + autre action -> ignoré
        MaZoneStore(app).enregistrerNouvelleZone(creerZone())
        receiver.onReceive(app, Intent("action.quelconque"))
        assertNull("une action tierce ne doit pas lancer BusService", Shadows.shadowOf(app).nextStartedService)

        // 3) Zone configurée + MY_PACKAGE_REPLACED -> démarre BusService
        receiver.onReceive(app, Intent(Intent.ACTION_MY_PACKAGE_REPLACED))
        val started = Shadows.shadowOf(app).nextStartedService
        assertNotNull("A76 : BusService doit être relancé après MY_PACKAGE_REPLACED si une zone est jointe", started)
        assertEquals(BusService::class.java.name, started!!.component?.className)
        assertNull(Shadows.shadowOf(app).nextStartedService)
    }
}
