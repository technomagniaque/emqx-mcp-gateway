package ca.technomagniaque.agentbus.assistant

import android.content.Context
import androidx.test.core.app.ApplicationProvider
import ca.technomagniaque.agentbus.crypto.CertificateChainValidator
import ca.technomagniaque.agentbus.crypto.KeyAliases
import ca.technomagniaque.agentbus.federation.AccesPasserelle
import ca.technomagniaque.agentbus.federation.MaZone
import ca.technomagniaque.agentbus.federation.MaZoneStore
import ca.technomagniaque.agentbus.federation.NiveauCriticite
import ca.technomagniaque.agentbus.federation.RattachementGroupe
import ca.technomagniaque.agentbus.federation.TypeClientZone
import ca.technomagniaque.agentbus.federation.TypeControleur
import ca.technomagniaque.agentbus.tls.TestPki
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.Robolectric
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import java.io.File

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35])
class AssistantSansEnvoiP7Test {

    private fun creerZone(): MaZone {
        val pki = TestPki("CA P7", "Org P7")
        return MaZone(
            zoneId = "zone-a",
            nomZone = "Zone A",
            organisationId = "organisation-a",
            nomOrganisation = "Organisation A",
            caPem = CertificateChainValidator.toPem(listOf(pki.caCert)),
            caSha256 = CertificateChainValidator.sha256Certificat(pki.caCert),
            identiteMachine = "mob-p7",
            cnCertificat = KeyAliases.cnTls("mob-p7"),
            serveurInscriptionUrl = "https://join.zone-a.example:8443",
            typeClient = TypeClientZone.TELEPHONE,
            groupe = RattachementGroupe("principal", TypeControleur.PRINCIPAL, "claude@serveur-a"),
            criticite = NiveauCriticite.STANDARD,
            acces = listOf(AccesPasserelle("gw.zone-a.example", 8883)),
            inscritLe = "2026-12-20T00:00:00Z",
            confianceJson = TestPki.confianceJsonPourTest("organisation-a", "zone-a", "claude@serveur-a", "standard", pki.caCert),
        )
    }

    @Test
    fun assistantSansAppuiNenvoieRienEtDescriptionInterrogerAgentEstHonnete() = runBlocking {
        val ctx = ApplicationProvider.getApplicationContext<Context>()
        val store = MaZoneStore(ctx)
        store.enregistrerNouvelleZone(creerZone())

        try {
            val serviceCls = Class.forName("ca.technomagniaque.agentbus.assistant.AgentBusAppFunctionsService")
                .asSubclass(AgentBusAppFunctionsEntryPoint::class.java)
            val svc = Robolectric.setupService(serviceCls)

            // 1) A71 : demande d'envoi par l'assistant sans appui -> refusée, rien ne part
            val repDonnee = svc.interrogerAgent("claude@serveur-a", "Bonjour sans appui", "zone-a")
            assertEquals("REFUSE", repDonnee.statut)
            assertTrue(
                "A71 : doit indiquer que l'envoi automatique est désactivé sans appui : ${repDonnee.contenu}",
                repDonnee.contenu.contains("désactivé", ignoreCase = true) ||
                    repDonnee.contenu.contains("application", ignoreCase = true),
            )

            // 2) Préparer un ordre depuis l'assistant n'envoie rien sans empreinte et appui dans l'app
            val repOrdre = svc.preparerOrdreBiometrique("claude@serveur-a", "redemarrer", "zone-a")
            assertEquals("OUVERTURE_APPLICATION_REQUISE", repOrdre.statut)
            assertTrue(repOrdre.confirmationBiometriqueRequise)

            // 3) A83 : le XML AppFunctions exposé à l'assistant ne doit pas prétendre que interrogerAgent « Envoie »
            val xmlStream = runCatching { ctx.assets.open("app_functions.xml") }.getOrNull()
                ?: requireNotNull(javaClass.classLoader?.getResourceAsStream("assets/app_functions.xml")) {
                    "assets/app_functions.xml généré par KSP introuvable"
                }
            val xml = xmlStream.bufferedReader().use { it.readText() }
            val blocInterroger = Regex("<appfunction>(?:(?!</appfunction>).)*?#interrogerAgent.*?</appfunction>", RegexOption.DOT_MATCHES_ALL)
                .find(xml)?.value
                ?: error("fonction interrogerAgent introuvable dans app_functions.xml")
            assertFalse(
                "A83 : la description exposée à l'assistant ne doit pas prétendre envoyer une question tant que l'envoi auto est désactivé : $blocInterroger",
                blocInterroger.contains("Envoie une question", ignoreCase = true),
            )
            assertTrue(
                "A83 : la description exposée doit expliquer que l'envoi sans appui est désactivé : $blocInterroger",
                blocInterroger.contains("désactivé", ignoreCase = true) ||
                    blocInterroger.contains("sans appui", ignoreCase = true),
            )

            // 4) Cohérence : MainActivity.onCheckAssistant n'expose pas non plus BusService.send à l'assistant
            val mainSource = File("src/main/java/ca/technomagniaque/agentbus/ui/MainActivity.kt").readText()
            val debutCheck = mainSource.indexOf("private fun onCheckAssistant()")
            val blocCheck = mainSource.substring(debutCheck, (debutCheck + 700).coerceAtMost(mainSource.length))
            assertFalse(
                "A71 : aucun PontBusAssistant ne doit appeler BusService.send sans appui : $blocCheck",
                blocCheck.contains("BusService.send("),
            )
        } finally {
            store.quitterZone(true, {})
        }
    }
}
