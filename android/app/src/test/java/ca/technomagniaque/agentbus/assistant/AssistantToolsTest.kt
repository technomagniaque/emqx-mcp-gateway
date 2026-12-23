package ca.technomagniaque.agentbus.assistant

import ca.technomagniaque.agentbus.bus.Address
import ca.technomagniaque.agentbus.bus.AgentPresence
import ca.technomagniaque.agentbus.bus.BusMessage
import ca.technomagniaque.agentbus.bus.BusProtocol
import ca.technomagniaque.agentbus.crypto.CertificateChainValidator
import ca.technomagniaque.agentbus.federation.AccesPasserelle
import ca.technomagniaque.agentbus.federation.CheminLien
import ca.technomagniaque.agentbus.federation.MaZone
import ca.technomagniaque.agentbus.federation.NiveauCriticite
import ca.technomagniaque.agentbus.federation.RattachementGroupe
import ca.technomagniaque.agentbus.federation.SautPasserelle
import ca.technomagniaque.agentbus.federation.TraceZone
import ca.technomagniaque.agentbus.federation.TypeClientZone
import ca.technomagniaque.agentbus.federation.TypeControleur
import ca.technomagniaque.agentbus.tls.TestPki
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
            AgentPresence("controleur@coord-exemple/111111", "en ligne", "Contrôleur zone"),
            AgentPresence("agent@autre-machine/222222", "en ligne", "Poste"),
        )
        var messagesSimules = listOf(
            BusMessage(
                id = "msg1",
                from = "agent@zone-b/333333",
                to = "agent@telephone-test/abc",
                text = "Température normale",
                thread = "supervision/temp",
                replyTo = null,
                data = null,
                sentAt = "2026-12-22T21:00:00+00:00",
                senderAccount = "connecteur-zone-b",
                signaturePresente = true,
                receivedAt = "2026-12-22T21:00:01+00:00",
                traceZone = TraceZone(
                    zoneOrigine = "zone-b",
                    zoneDestination = "zone-a",
                    chemin = listOf(SautPasserelle("zone-b", "gw-zone-b", "org-b", "2026-12-22T21:00:00Z")),
                ),
            )
        )
        var reponseSupervision: String = "0 alerte critique"

        override fun agentsEnLigne(): List<AgentPresence> = agentsSimules
        override fun derniersMessages(limite: Int): List<BusMessage> = messagesSimules.take(limite)
        override fun envoyerQuestionDonnee(destinataire: String, question: String, zoneCible: String?): ResultatEnvoiQuestion {
            questionsEnvoyees += Triple(destinataire, question, zoneCible)
            return ResultatEnvoiQuestion.Envoye(id = "q-1")
        }

        override fun appelerSupervisionLecture(outil: String, parametres: Map<String, String>): String =
            "$outil -> $reponseSupervision"
    }

    private fun maZoneTest(): MaZone {
        val pki = TestPki("Zone A CA", "Org A")
        return MaZone(
            zoneId = "zone-a",
            nomZone = "Zone A",
            organisationId = "org-a",
            nomOrganisation = "Organisation A",
            caPem = CertificateChainValidator.toPem(listOf(pki.caCert)),
            caSha256 = CertificateChainValidator.sha256Certificat(pki.caCert),
            identiteMachine = "test-id",
            cnCertificat = "telephone-test-id",
            serveurInscriptionUrl = "https://join.zone-a.example:8443",
            typeClient = TypeClientZone.TELEPHONE,
            groupe = RattachementGroupe("groupe-sous", TypeControleur.SOUS_CONTROLEUR, "controleur@coord-exemple"),
            criticite = NiveauCriticite.CRITIQUE,
            acces = listOf(AccesPasserelle("gw.zone-a.example", 8883, CheminLien.WAN_SANS_VPN, 1)),
            inscritLe = "2026-12-22T21:00:00Z",
        )
    }

    @Test
    fun listeFermeeOutilsRefuseOutilInconnuEtOutilEcritureSupervision() {
        val pont = FauxPontBus()
        val catalogue = CatalogueOutilsFerme(pont, ::maZoneTest)

        assertEquals(6, CatalogueOutilsFerme.NOMS_AUTORISES.size)
        val inconnu = catalogue.executer("executer_shell", mapOf("cmd" to "rm -rf /"))
        assertTrue(inconnu is ResultatOutil.Refuse)

        val ecriture = catalogue.executer("lire_supervision", mapOf("outil" to "hostgroup.create"))
        assertTrue("écriture MCP doit être refusée : $ecriture", ecriture is ResultatOutil.Refuse)

        val lecture = catalogue.executer("lire_supervision", mapOf("outil" to "problem.get"))
        assertTrue("lecture MCP autorisée : $lecture", lecture is ResultatOutil.SuccesLecture)
    }

    @Test
    fun lectureExposeMaZoneEtTraceInterZoneSansEmpreinte() {
        val pont = FauxPontBus()
        val catalogue = CatalogueOutilsFerme(pont, ::maZoneTest)

        val agents = catalogue.executer("lister_agents", emptyMap()) as ResultatOutil.SuccesLecture
        assertTrue(agents.contenu.contains("controleur@coord-exemple/111111"))

        val zones = catalogue.executer("lister_zones", emptyMap()) as ResultatOutil.SuccesLecture
        assertTrue(zones.contenu.contains("zone-a"))
        assertTrue(zones.contenu.contains("controleur@coord-exemple"))
        assertTrue(zones.contenu.contains("passerelle"))

        val inbox = catalogue.executer("lire_messages", mapOf("limite" to "5")) as ResultatOutil.SuccesLecture
        assertTrue(inbox.contenu.contains("zone-b -> zone-a"))
        assertFalse(inbox.contenu.contains("[signé]"))
        assertTrue(inbox.contenu.contains("[signature non vérifiée]"))
    }

    @Test
    fun preparerOrdreExigeBiometrieEtViseUniquementSonControleur() {
        val pont = FauxPontBus()
        val catalogue = CatalogueOutilsFerme(pont, ::maZoneTest)

        val ok = catalogue.executer(
            "preparer_ordre_biometrique",
            mapOf("destinataire" to "controleur@coord-exemple", "texte" to "Vérifier l'état"),
        )
        assertTrue("un ordre doit exiger la biométrie : $ok", ok is ResultatOutil.ConfirmationBiometriqueRequise)
        val req = (ok as ResultatOutil.ConfirmationBiometriqueRequise).demande
        assertEquals("zone-a", req.zoneCible)
        assertEquals("controleur@coord-exemple", req.destinataire)
        assertTrue(req.exigePlanPuisSecondeEmpreinte)
        assertTrue("aucun envoi automatique sur le bus", pont.questionsEnvoyees.isEmpty())

        // Ordre vers un autre contrôleur ou une autre zone : refusé
        val autreZone = catalogue.executer(
            "preparer_ordre_biometrique",
            mapOf("destinataire" to "controleur@coord-exemple", "texte" to "Action", "zone" to "zone-b"),
        )
        assertTrue(autreZone is ResultatOutil.Refuse)

        val nonCoord = catalogue.executer(
            "preparer_ordre_biometrique",
            mapOf("destinataire" to "agent@autre-machine", "texte" to "Action"),
        )
        assertTrue(nonCoord is ResultatOutil.Refuse)
    }

    @Test
    fun interrogerAgentTransmetSansTableauDroitsLocauxEtRefuseSiAucuneZone() {
        val pont = FauxPontBus()
        val sansZone = CatalogueOutilsFerme(pont) { null }
        assertTrue(
            sansZone.executer("interroger_agent", mapOf("destinataire" to "pair@autre/1", "question" to "État ?")) is ResultatOutil.Refuse
        )

        val catalogue = CatalogueOutilsFerme(pont, ::maZoneTest)
        val ok = catalogue.executer(
            "interroger_agent",
            mapOf("destinataire" to "agent@zone-b", "question" to "État du service ?", "zone" to "zone-b"),
        )
        assertTrue("la passerelle arbitre les droits : l'app transmet si adresse valide", ok is ResultatOutil.SuccesLecture)
        assertEquals(1, pont.questionsEnvoyees.size)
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
        assertTrue(r3 is ExecutionPremierPlan.FilePleine)

        file.definirPremierPlan(true)
        assertEquals(listOf("q1", "q2"), file.drainerEnAttente())
        assertEquals(0, file.enAttenteCount())
        assertEquals(ExecutionPremierPlan.Execute("résultat immédiat"), file.soumettreSiPremierPlan("q4") { "résultat immédiat" })
    }

    @Test
    fun profilAppareilMultiAndroidNeutre() {
        val samsung = ProfilAppareil.normaliser(
            identiteMachine = "s26u",
            nomAffiche = "Samsung Galaxy S26 Ultra",
            exigerStrongBox = false,
        )
        assertEquals("s26u", samsung.identiteMachine)
        assertEquals("telephone-s26u-tls", samsung.aliasTls)
        assertEquals("telephone-s26u-ordres", samsung.cnOrdres)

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
        val adaptateur = AdaptateurAppFunctions(CatalogueOutilsFerme(pont, ::maZoneTest))

        val zones = adaptateur.listerZones()
        assertEquals("OK", zones.statut)
        assertFalse(zones.confirmationBiometriqueRequise)
        assertTrue(zones.contenu.contains("zone-a"))

        val ordreOk = adaptateur.preparerOrdreBiometrique("controleur@coord-exemple", "Vérifier", "zone-a")
        assertEquals("BIOMETRIE_REQUISE", ordreOk.statut)
        assertTrue(ordreOk.confirmationBiometriqueRequise)

        val ordreAutreZone = adaptateur.preparerOrdreBiometrique("controleur@coord-exemple", "Action", "zone-b")
        assertEquals("REFUSE", ordreAutreZone.statut)
        assertFalse(ordreAutreZone.confirmationBiometriqueRequise)

        val ecriture = adaptateur.lireSupervision("host.delete")
        assertEquals("REFUSE", ecriture.statut)
    }

    @Test
    fun lireMessagesNafficheJamaisSigneSansVerificationCryptographique() {
        val me = Address("agent", "telephone-test", "inst1")
        val raw = """{"id":"m-sig","from":"inconnu@hote/1","to":"$me","text":"faux message","thread":"t","reply_to":null,"data":null,"sent_at":"2026-12-22T21:00:00+00:00","signature":{"v":1}}"""
        val msg = BusProtocol.parseIncoming(me, "agents/msg/telephone-test/agent/inst1/autre", raw.toByteArray(Charsets.UTF_8))
        assertNotNull(msg)
        val pont = FauxPontBus().apply { messagesSimules = listOf(msg!!) }
        val catalogue = CatalogueOutilsFerme(pont, ::maZoneTest)
        val res = catalogue.executer(CatalogueOutilsFerme.OUTIL_LIRE_MESSAGES, mapOf("limite" to "5")) as ResultatOutil.SuccesLecture
        assertFalse("A19 : ne doit pas afficher [signé] sans vérification : ${res.contenu}", res.contenu.contains("[signé]"))
        assertTrue("A19 : doit signaler la signature non vérifiée : ${res.contenu}", res.contenu.contains("[signature non vérifiée]"))
    }
}
