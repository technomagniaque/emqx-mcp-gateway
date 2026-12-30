package ca.technomagniaque.agentbus.federation

import android.content.Context
import android.widget.TextView
import androidx.test.core.app.ApplicationProvider
import androidx.work.testing.WorkManagerTestInitHelper
import ca.technomagniaque.agentbus.crypto.CertificateChainValidator
import ca.technomagniaque.agentbus.mqtt.BusClient
import ca.technomagniaque.agentbus.mqtt.BusService
import ca.technomagniaque.agentbus.mqtt.InternetAvailability
import ca.technomagniaque.agentbus.tls.TestPki
import ca.technomagniaque.agentbus.ui.MainActivity
import org.junit.After
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import org.junit.runner.RunWith
import org.robolectric.Robolectric
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import java.io.File

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35])
class RevocationsAbimeesA88Test {

    @get:Rule
    val tmp = TemporaryFolder()

    @Before
    fun init() {
        val ctx = ApplicationProvider.getApplicationContext<Context>()
        WorkManagerTestInitHelper.initializeTestWorkManager(ctx)
        BusService.preparerSessionPourTest(null)
    }

    @After
    fun tearDown() {
        BusService.preparerSessionPourTest(null)
        BusService.reinitialiserEtat()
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
            identiteMachine = "mob-a88",
            serveurInscriptionUrl = "https://join.exemple.org:8443",
            groupe = RattachementGroupe("principal", TypeControleur.PRINCIPAL, "claude@serveur-a"),
            criticite = NiveauCriticite.STANDARD,
            acces = listOf(AccesPasserelle("gw.exemple.org", 8883)),
            inscritLe = "2026-12-20T00:00:00Z",
            confianceJson = TestPki.confianceJsonPourTest("organisation-a", "zone-a", "claude@serveur-a", "standard", caApp.caCert, caHl.caCert),
        )
    }

    private fun verifierCasFichierAbime(nomCas: String, contenu: String) {
        val ctx = ApplicationProvider.getApplicationContext<Context>()
        val store = MaZoneStore(ctx)
        val zone = creerZone()
        store.enregistrerNouvelleZone(zone)

        val fichierRev = File(ctx.filesDir, "agentbus-revocations.json")
        fichierRev.writeText(contenu, Charsets.UTF_8)

        // 1) MagasinRevocations ne plante pas, met de côté et alerte clairement
        val magasinDirect = File(tmp.root, "rev-$nomCas.json").apply { writeText(contenu, Charsets.UTF_8) }
        val magasin = MagasinRevocations(magasinDirect)
        val fieldAvert = MagasinRevocations::class.java.declaredFields.firstOrNull { it.name == "avertissementChargement" }
        assertNotNull("A88 ($nomCas) : MagasinRevocations doit exposer avertissementChargement", fieldAvert)
        fieldAvert!!.isAccessible = true
        val alerteMag = fieldAvert.get(magasin) as? String
        assertFalse("A88 ($nomCas) : avertissementChargement ne doit pas être vide", alerteMag.isNullOrBlank())
        assertTrue(
            "A88 ($nomCas) : doit prévenir que les révocations ne sont plus garanties : $alerteMag",
            alerteMag!!.contains("révocation", ignoreCase = true) || alerteMag.contains("revocation", ignoreCase = true),
        )

        // Le fichier abîmé doit être gardé de côté (pas silencieusement supprimé)
        val copies = tmp.root.listFiles { _, name ->
            name.startsWith("rev-$nomCas.json") && name != "rev-$nomCas.json"
        }.orEmpty()
        assertTrue("A88 ($nomCas) : fichier abîmé conservé de côté", copies.any { it.readText(Charsets.UTF_8) == contenu })

        // 2) BusService démarre sans planter malgré agentbus-revocations.json abîmé et alerte MainActivity
        val svcController = Robolectric.buildService(BusService::class.java).create().startCommand(0, 0)
        try {
            // A112 : le chargement des révocations dans BusService se fait hors du fil principal.
            val finAttente = System.currentTimeMillis() + 3_000L
            while (BusService.state.value.avertissementStockage == null && System.currentTimeMillis() < finAttente) {
                Thread.sleep(20L)
            }
            val etat = BusService.state.value
            val client = BusClient(
                ca = zone.caCertificate(),
                identiteMachine = zone.identiteMachine,
                instance = "i1",
                listener = {},
                candidates = { emptyList() },
                internet = { InternetAvailability.Unavailable("test") },
                zone = zone,
                magasinRevocations = magasin,
            )
            val etatClient = BusClient::class.java.getDeclaredField("state").apply { isAccessible = true }.get(client) as ca.technomagniaque.agentbus.mqtt.BusState
            assertTrue(
                "A88 ($nomCas) : BusState initial doit signaler les révocations abîmées : $etat / $etatClient",
                (etat.avertissementStockage?.contains("révocation", ignoreCase = true) == true ||
                    etat.lastError?.contains("révocation", ignoreCase = true) == true) &&
                    (etatClient.avertissementStockage?.contains("révocation", ignoreCase = true) == true ||
                        etatClient.lastError?.contains("révocation", ignoreCase = true) == true),
            )

            // MainActivity affiche l'alerte sans faire comme si tout allait bien
            val actController = Robolectric.buildActivity(MainActivity::class.java).create().start().resume()
            val statusText = (MainActivity::class.java.getDeclaredField("status").apply { isAccessible = true }.get(actController.get()) as TextView).text.toString()
            assertTrue(
                "A88 ($nomCas) : l'écran doit alerter sur les révocations perdues : '$statusText'",
                statusText.contains("révocation", ignoreCase = true),
            )
            actController.destroy()
        } finally {
            svcController.destroy()
            BusService.stopAndWait(ctx, 1_000L)
        }

        // 3) « Quitter cette zone » (effacerRevocations + quitterZone) fonctionne toujours
        assertTrue(
            "A88 ($nomCas) : effacerRevocations doit réussir sans planter",
            BusService.effacerRevocations(ctx),
        )
        store.quitterZone(
            confirmationExplicite = true,
            effacerCles = {},
            effacerReglages = {
                assertTrue(BusService.effacerRevocations(ctx))
                assertTrue(BusService.effacerRegistreAntiRejeu(ctx))
            },
        )
        assertTrue("A88 ($nomCas) : quitterZone doit réussir", store.charger() == null)
        assertFalse(fichierRev.exists())
    }

    @Test
    fun fichierRevocationsVideOuTronqueNePlantePasAlerteEtPermetQuitterEtFsyncPresent() {
        val source = File("src/main/java/ca/technomagniaque/agentbus/federation/Revocations.kt").readText(Charsets.UTF_8)
        assertTrue(
            "A88 : MagasinRevocations doit utiliser fd.sync() (fsync) à l'écriture",
            source.contains("fd.sync()"),
        )
        verifierCasFichierAbime("vide", "")
        verifierCasFichierAbime("tronque", "{\"v\":1,\"documents\":{\"k\":\"tronque")
    }
}
