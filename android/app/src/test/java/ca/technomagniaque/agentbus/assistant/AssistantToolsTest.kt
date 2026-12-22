package ca.technomagniaque.agentbus.assistant

import ca.technomagniaque.agentbus.bus.Address
import ca.technomagniaque.agentbus.bus.AgentPresence
import ca.technomagniaque.agentbus.bus.BusMessage
import ca.technomagniaque.agentbus.bus.BusProtocol
import ca.technomagniaque.agentbus.federation.AncreOrganisation
import ca.technomagniaque.agentbus.federation.CheminLien
import ca.technomagniaque.agentbus.federation.ConfigurationFederation
import ca.technomagniaque.agentbus.federation.GouvernanceZone
import ca.technomagniaque.agentbus.federation.NiveauCriticite
import ca.technomagniaque.agentbus.federation.PasserelleEndpoint
import ca.technomagniaque.agentbus.federation.RegleTraversee
import ca.technomagniaque.agentbus.federation.SautPasserelle
import ca.technomagniaque.agentbus.federation.TraceZone
import ca.technomagniaque.agentbus.federation.ZoneConfiguration
import ca.technomagniaque.agentbus.mqtt.EndpointSelector
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test

class AssistantToolsTest {

    private class FauxPontBus : PontBusAssistant {
        val questionsEnvoyees = mutableListOf<Triple<String, String, String?>>()
        var agentsSimules = listOf(
            AgentPresence("claude@agy-cli/111111", "en ligne", "Coordinateur apart-lab"),
            AgentPresence("gemini@etituxedo/222222", "en ligne", "Poste etituxedo"),
        )
        var messagesSimules = listOf(
            BusMessage(
                id = "msg1",
                from = "claude@ffjd-coord/333333",
                to = "agent@android-test/abc",
                text = "Température normale",
                thread = "supervision/temp",
                replyTo = null,
                data = null,
                sentAt = "2026-12-22T21:00:00+00:00",
                senderAccount = "agent-ffjd-coord",
                signaturePresente = true,
                receivedAt = "2026-12-22T21:00:01+00:00",
                traceZone = TraceZone(
                    zoneOrigine = "ffjd",
                    zoneDestination = "apart-lab",
                    chemin = listOf(SautPasserelle("ffjd", "gw-ffjd", "org-famille", "2026-12-22T21:00:00Z")),
                ),
            )
        )
        var reponseSupervision: String = "Zabbix : 0 alerte critique"

        override fun agentsEnLigne(): List<AgentPresence> = agentsSimules
        override fun derniersMessages(limite: Int): List<BusMessage> = messagesSimules.take(limite)
        override fun envoyerQuestionDonnee(destinataire: String, question: String, zoneCible: String?): ResultatEnvoiQuestion {
            questionsEnvoyees += Triple(destinataire, question, zoneCible)
            return ResultatEnvoiQuestion.Envoye(id = "q-1")
        }

        override fun appelerSupervisionLecture(outil: String, parametres: Map<String, String>): String =
            "$outil -> $reponseSupervision"
    }

    private fun federationTest(): ConfigurationFederation = ConfigurationFederation(
        zoneLocale = "apart-lab",
        organisations = listOf(
            AncreOrganisation("org-etienne", "Étienne", "a".repeat(64)),
            AncreOrganisation("org-ami", "Ami", "b".repeat(64)),
        ),
        zones = listOf(
            ZoneConfiguration(
                zoneId = "apart-lab",
                nom = "Apart-Lab",
                organisations = listOf("org-etienne"),
                gouvernance = GouvernanceZone.ORGANISATION_UNIQUE,
                criticite = NiveauCriticite.STANDARD,
                coordinateurHost = "agy-cli",
                passerelles = listOf(
                    PasserelleEndpoint("gw-apart", EndpointSelector.uniqueEndpoint("gw.apart.example", 8883), CheminLien.WAN_SANS_VPN, "org-etienne"),
                ),
            ),
            ZoneConfiguration(
                zoneId = "raye",
                nom = "Raye prod",
                organisations = listOf("org-ami"),
                gouvernance = GouvernanceZone.ORGANISATION_UNIQUE,
                criticite = NiveauCriticite.PRODUCTION_CRITIQUE,
                coordinateurHost = "raye-coord",
                passerelles = listOf(
                    PasserelleEndpoint("gw-raye", EndpointSelector.uniqueEndpoint("gw.raye.example", 8883), CheminLien.WAN_SANS_VPN, "org-ami"),
                ),
            ),
        ),
        regles = listOf(
            RegleTraversee(
                zoneOrigine = "apart-lab",
                zoneDestination = "raye",
                autoriserDonnees = true,
                autoriserOrdres = false,
                approbationsOrigine = setOf("org-etienne"),
                approbationsDestination = setOf("org-ami"),
                sujetsAutorises = setOf("questions/*"),
            ),
        ),
    )

    @Test
    fun listeFermeeOutilsRefuseOutilInconnuEtOutilEcritureSupervision() {
        val pont = FauxPontBus()
        val catalogue = CatalogueOutilsFerme(pont, ::federationTest)

        assertEquals(6, CatalogueOutilsFerme.NOMS_AUTORISES.size)
        val inconnu = catalogue.executer("executer_shell", mapOf("cmd" to "rm -rf /"))
        assertTrue(inconnu is ResultatOutil.Refuse)

        // Zabbix : liste blanche lecture seule (*.get) — toute écriture refusée
        val ecriture = catalogue.executer("lire_supervision", mapOf("outil" to "hostgroup.create"))
        assertTrue("écriture MCP doit être refusée : $ecriture", ecriture is ResultatOutil.Refuse)

        val lecture = catalogue.executer("lire_supervision", mapOf("outil" to "problem.get"))
        assertTrue("lecture MCP autorisée : $lecture", lecture is ResultatOutil.SuccesLecture)
    }

    @Test
    fun lectureExposeLaTraceInterZoneSansEmpreinte() {
        val pont = FauxPontBus()
        val catalogue = CatalogueOutilsFerme(pont, ::federationTest)

        val agents = catalogue.executer("lister_agents", emptyMap()) as ResultatOutil.SuccesLecture
        assertTrue(agents.contenu.contains("claude@agy-cli/111111"))

        val zones = catalogue.executer("lister_zones", emptyMap()) as ResultatOutil.SuccesLecture
        assertTrue(zones.contenu.contains("apart-lab"))
        assertTrue(zones.contenu.contains("raye"))
        assertTrue(zones.contenu.contains("PRODUCTION_CRITIQUE"))

        val inbox = catalogue.executer("lire_messages", mapOf("limite" to "5")) as ResultatOutil.SuccesLecture
        assertTrue(inbox.contenu.contains("ffjd -> apart-lab"))
    }

    @Test
    fun preparerOrdreExigeToujoursBiometrieEtRespecteDroitsInterZones() {
        val pont = FauxPontBus()
        val catalogue = CatalogueOutilsFerme(pont, ::federationTest)

        // Ordre local vers le coordinateur apart-lab : jamais envoyé directement, retourne DemandeConfirmationBiometrique
        val local = catalogue.executer(
            "preparer_ordre_biometrique",
            mapOf("destinataire" to "claude@agy-cli", "texte" to "Vérifier les sauvegardes", "zone" to "apart-lab"),
        )
        assertTrue("un ordre doit exiger la biométrie : $local", local is ResultatOutil.ConfirmationBiometriqueRequise)
        val req = (local as ResultatOutil.ConfirmationBiometriqueRequise).demande
        assertEquals("apart-lab", req.zoneCible)
        assertEquals("claude@agy-cli", req.destinataire)
        assertTrue(req.exigePlanPuisSecondeEmpreinte)
        assertTrue("aucun envoi automatique sur le bus", pont.questionsEnvoyees.isEmpty())

        // Ordre inter-zone vers raye (autoriserOrdres = false) : refusé avant même la biométrie
        val versRaye = catalogue.executer(
            "preparer_ordre_biometrique",
            mapOf("destinataire" to "claude@raye-coord", "texte" to "Redémarrer", "zone" to "raye"),
        )
        assertTrue("ordre vers raye non autorisé doit être refusé : $versRaye", versRaye is ResultatOutil.Refuse)

        // Ordre vers un hôte non coordinateur : refusé
        val nonCoord = catalogue.executer(
            "preparer_ordre_biometrique",
            mapOf("destinataire" to "gemini@etituxedo", "texte" to "Action", "zone" to "apart-lab"),
        )
        assertTrue(nonCoord is ResultatOutil.Refuse)
    }

    @Test
    fun questionInterZoneRespecteLaPolitiqueDeFederation() {
        val pont = FauxPontBus()
        val catalogue = CatalogueOutilsFerme(pont, ::federationTest)

        val ok = catalogue.executer(
            "interroger_agent",
            mapOf("destinataire" to "claude@raye-coord", "question" to "État du service ?", "zone" to "raye", "sujet" to "questions/etat"),
        )
        assertTrue(ok is ResultatOutil.SuccesLecture)
        assertEquals(1, pont.questionsEnvoyees.size)

        val refuse = catalogue.executer(
            "interroger_agent",
            mapOf("destinataire" to "claude@raye-coord", "question" to "Admin ?", "zone" to "raye", "sujet" to "admin/secret"),
        )
        assertTrue(refuse is ResultatOutil.Refuse)
    }

    @Test
    fun gestionnairePremierPlanMetEnFileLorsDeBackgroundUseBlocked() {
        val file = GestionnairePremierPlan(capaciteMax = 2)
        assertFalse(file.auPremierPlan)

        val r1 = file.soumettreSiPremierPlan("q1") { "ok" }
        assertTrue(r1 is ExecutionPremierPlan.EnAttentePremierPlan)
        assertEquals(1, file.enAttenteCount())

        file.soumettreSiPremierPlan("q2") { "ok" }
        val r3 = file.soumettreSiPremierPlan("q3") { "ok" }
        assertTrue("file bornée : pas de croissance infinie", r3 is ExecutionPremierPlan.FilePleine)

        file.definirPremierPlan(true)
        val videe = file.drainerEnAttente()
        assertEquals(listOf("q1", "q2"), videe)
        assertEquals(0, file.enAttenteCount())

        val direct = file.soumettreSiPremierPlan("q4") { "résultat immédiat" }
        assertEquals(ExecutionPremierPlan.Execute("résultat immédiat"), direct)
    }

    @Test
    fun profilAppareilMultiAndroidSansDependancePixelCodeeEnDur() {
        val pixel = ProfilAppareil.defautRetrocompatible()
        assertEquals("pixel11pro", pixel.hostId)
        assertTrue(pixel.exigerStrongBox)

        val samsung = ProfilAppareil.normaliser(
            hostId = "Galaxy S26 Ultra",
            nomAffiche = "Samsung Galaxy S26 Ultra",
            exigerStrongBox = true,
        )
        assertEquals("galaxy-s26-ultra", samsung.hostId)
        assertEquals("agent-galaxy-s26-ultra", samsung.compteBus)
        assertEquals("agent-galaxy-s26-ultra-ordres", samsung.cnOrdres)

        val cap = CapacitesAndroid(
            sdkInt = 36,
            appFunctionsDisponible = true,
            etatGeminiNano = EtatGeminiNano.DISPONIBLE,
            functionCallingSupporte = true,
            niveauSecuriteCles = NiveauSecuriteMaterielle.STRONGBOX,
            biometrieForteDisponible = true,
        )
        assertTrue(cap.pretPourAssistantLocal)
        assertTrue(cap.pretPourConnectedApps)
        assertNotNull(cap.resumeLisible())

        val capSansNano = cap.copy(
            sdkInt = 35,
            appFunctionsDisponible = false,
            etatGeminiNano = EtatGeminiNano.INDISPONIBLE,
            functionCallingSupporte = false,
        )
        assertFalse(capSansNano.pretPourAssistantLocal)
        assertFalse(capSansNano.pretPourConnectedApps)
    }

    @Test
    fun adaptateurAppFunctionsPartageLeCatalogueFermeEtExigeBiometriePourOrdre() = runBlocking {
        val pont = FauxPontBus()
        val adaptateur = AdaptateurAppFunctions(CatalogueOutilsFerme(pont, ::federationTest))

        val zones = adaptateur.listerZones()
        assertEquals("OK", zones.statut)
        assertFalse(zones.confirmationBiometriqueRequise)
        assertTrue(zones.contenu.contains("raye"))

        val ordreLocal = adaptateur.preparerOrdreBiometrique("claude@agy-cli", "Vérifier ZFS", "apart-lab")
        assertEquals("BIOMETRIE_REQUISE", ordreLocal.statut)
        assertTrue(ordreLocal.confirmationBiometriqueRequise)

        val ordreRaye = adaptateur.preparerOrdreBiometrique("claude@raye-coord", "Redémarrer", "raye")
        assertEquals("REFUSE", ordreRaye.statut)
        assertFalse(ordreRaye.confirmationBiometriqueRequise)

        val ecriture = adaptateur.lireSupervision("host.delete")
        assertEquals("REFUSE", ecriture.statut)
    }

    @Test
    fun lireMessagesNafficheJamaisSigneSansVerificationCryptographique() {
        val me = Address("agent", "tel-test", "inst1")
        val raw = """{"id":"m-sig","from":"inconnu@hote/1","to":"$me","text":"faux message","thread":"t","reply_to":null,"data":null,"sent_at":"2026-12-22T21:00:00+00:00","signature":{"v":1}}"""
        val msg = BusProtocol.parseIncoming(me, "agents/msg/tel-test/agent/inst1/autre", raw.toByteArray(Charsets.UTF_8))
        assertNotNull(msg)
        val pont = FauxPontBus().apply { messagesSimules = listOf(msg!!) }
        val catalogue = CatalogueOutilsFerme(pont, ::federationTest)
        val res = catalogue.executer(CatalogueOutilsFerme.OUTIL_LIRE_MESSAGES, mapOf("limite" to "5")) as ResultatOutil.SuccesLecture
        assertFalse("A19 : ne doit pas afficher [signé] sans vérification : ${res.contenu}", res.contenu.contains("[signé]"))
        assertTrue("A19 : doit signaler la signature non vérifiée : ${res.contenu}", res.contenu.contains("[signature non vérifiée]"))
    }
}
