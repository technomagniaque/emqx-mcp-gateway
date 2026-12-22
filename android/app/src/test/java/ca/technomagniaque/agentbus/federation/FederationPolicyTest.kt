package ca.technomagniaque.agentbus.federation

import ca.technomagniaque.agentbus.bus.Address
import ca.technomagniaque.agentbus.bus.BusProtocol
import ca.technomagniaque.agentbus.bus.CanonicalJson
import ca.technomagniaque.agentbus.bus.EtienneOrder
import ca.technomagniaque.agentbus.bus.OrderSignature
import ca.technomagniaque.agentbus.mqtt.EndpointSelector
import ca.technomagniaque.agentbus.tls.TestPki
import java.security.Signature
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.time.Instant

class FederationPolicyTest {

    private val caApart = "a".repeat(64)
    private val caFfjd = "b".repeat(64)
    private val caAmi = "c".repeat(64)
    private val caNouvelle = "d".repeat(64)

    private fun configQuatreZones(): ConfigurationFederation = ConfigurationFederation(
        zoneLocale = "apart-lab",
        organisations = listOf(
            AncreOrganisation("org-etienne", "Étienne", caApart),
            AncreOrganisation("org-famille", "Famille (ffjd)", caFfjd),
            AncreOrganisation("org-ami", "Ami (raye/homelab)", caAmi),
        ),
        zones = listOf(
            ZoneConfiguration(
                zoneId = "apart-lab",
                nom = "Appartement",
                organisations = listOf("org-etienne"),
                gouvernance = GouvernanceZone.ORGANISATION_UNIQUE,
                criticite = NiveauCriticite.STANDARD,
                coordinateurHost = "agy-cli",
                passerelles = listOf(
                    PasserelleEndpoint("gw-apart-wan", EndpointSelector.uniqueEndpoint("gw.apart.example", 8883), CheminLien.WAN_SANS_VPN, "org-etienne", priorite = 1),
                    PasserelleEndpoint("gw-apart-vpn", EndpointSelector.uniqueEndpoint("2001:db8:1::10", 8883), CheminLien.VPN, "org-etienne", priorite = 2),
                ),
            ),
            ZoneConfiguration(
                zoneId = "ffjd",
                nom = "Ferme des cousins",
                organisations = listOf("org-famille"),
                gouvernance = GouvernanceZone.ORGANISATION_UNIQUE,
                criticite = NiveauCriticite.CRITIQUE,
                coordinateurHost = "ffjd-coord",
                passerelles = listOf(
                    PasserelleEndpoint("gw-ffjd-vpn", EndpointSelector.uniqueEndpoint("gw.ffjd.internal", 8883), CheminLien.VPN, "org-famille", priorite = 1),
                ),
            ),
            ZoneConfiguration(
                zoneId = "homelab",
                nom = "Homelab partagé",
                organisations = listOf("org-etienne", "org-ami"),
                gouvernance = GouvernanceZone.CONJOINTE,
                criticite = NiveauCriticite.STANDARD,
                coordinateurHost = "homelab-coord",
                passerelles = listOf(
                    PasserelleEndpoint("gw-homelab-wan", EndpointSelector.uniqueEndpoint("gw.homelab.example", 8883), CheminLien.WAN_SANS_VPN, "org-ami", priorite = 1),
                ),
            ),
            ZoneConfiguration(
                zoneId = "raye",
                nom = "Production rayelinux.com",
                organisations = listOf("org-ami"),
                gouvernance = GouvernanceZone.ORGANISATION_UNIQUE,
                criticite = NiveauCriticite.PRODUCTION_CRITIQUE,
                coordinateurHost = "raye-coord",
                passerelles = listOf(
                    PasserelleEndpoint("gw-raye-wan", EndpointSelector.uniqueEndpoint("gw.rayelinux.example", 8883), CheminLien.WAN_SANS_VPN, "org-ami", priorite = 1),
                ),
            ),
        ),
        regles = listOf(
            // apart-lab -> ffjd : données autorisées des deux côtés, ordres refusés
            RegleTraversee(
                zoneOrigine = "apart-lab",
                zoneDestination = "ffjd",
                autoriserDonnees = true,
                autoriserOrdres = false,
                approbationsOrigine = setOf("org-etienne"),
                approbationsDestination = setOf("org-famille"),
                sujetsAutorises = setOf("supervision/*", "questions/*"),
            ),
            // apart-lab -> homelab : gestion conjointe, mais un seul administrateur a approuvé -> doit échouer
            RegleTraversee(
                zoneOrigine = "apart-lab",
                zoneDestination = "homelab",
                autoriserDonnees = true,
                autoriserOrdres = true,
                approbationsOrigine = setOf("org-etienne"),
                approbationsDestination = setOf("org-etienne"), // manque org-ami !
                sujetsAutorises = setOf("*"),
            ),
            // apart-lab -> raye : aucune règle -> refus par défaut
        ),
    )

    @Test
    fun refusParDefautVersZoneProductionRaye() {
        val politique = PolitiqueFederation(configQuatreZones())
        val dDonnees = politique.evaluerTraversee("apart-lab", "raye", estOrdre = false, sujet = "questions/etat")
        val dOrdre = politique.evaluerTraversee("apart-lab", "raye", estOrdre = true, sujet = "ordres-etienne")
        assertTrue(dDonnees is DecisionTraversee.Refusee)
        assertTrue(dOrdre is DecisionTraversee.Refusee)
    }

    @Test
    fun accordDesDeuxCotesEtFiltrageSujetsEtRefusOrdreNonPermis() {
        val politique = PolitiqueFederation(configQuatreZones())

        val ok = politique.evaluerTraversee("apart-lab", "ffjd", estOrdre = false, sujet = "supervision/zabbix")
        assertTrue("données autorisées sur sujet permis : $ok", ok is DecisionTraversee.Autorisee)

        val horsSujet = politique.evaluerTraversee("apart-lab", "ffjd", estOrdre = false, sujet = "admin/redemarrage")
        assertTrue(horsSujet is DecisionTraversee.Refusee)

        val ordreRefuse = politique.evaluerTraversee("apart-lab", "ffjd", estOrdre = true, sujet = "supervision/zabbix")
        assertTrue(ordreRefuse is DecisionTraversee.Refusee)
    }

    @Test
    fun gestionConjointeHomelabExigeToutesLesOrganisations() {
        val base = configQuatreZones()
        val refuseSansAmi = PolitiqueFederation(base)
            .evaluerTraversee("apart-lab", "homelab", estOrdre = false, sujet = "questions/test")
        assertTrue("homelab exige accord conjoint : $refuseSansAmi", refuseSansAmi is DecisionTraversee.Refusee)

        val avecAccordConjoint = base.copy(
            regles = base.regles.map {
                if (it.zoneDestination == "homelab") {
                    it.copy(approbationsDestination = setOf("org-etienne", "org-ami"))
                } else it
            },
        )
        val ok = PolitiqueFederation(avecAccordConjoint)
            .evaluerTraversee("apart-lab", "homelab", estOrdre = true, sujet = "ordres-etienne")
        assertTrue("homelab autorisé avec accord des deux admins : $ok", ok is DecisionTraversee.Autorisee)
    }

    @Test
    fun organisationRevoqueeBloqueTouteTraversee() {
        val base = configQuatreZones()
        val revoquee = base.copy(
            organisations = base.organisations.map {
                if (it.organisationId == "org-famille") it.copy(revoquee = true) else it
            },
        )
        val res = PolitiqueFederation(revoquee)
            .evaluerTraversee("apart-lab", "ffjd", estOrdre = false, sujet = "supervision/zabbix")
        assertTrue(res is DecisionTraversee.Refusee)
        assertTrue((res as DecisionTraversee.Refusee).raison.contains("révoquée", ignoreCase = true))
    }

    @Test
    fun ajoutNouvelleZoneParSimpleConfigurationSansCodeFige() {
        val base = configQuatreZones()
        val nouvelleOrg = AncreOrganisation("org-atelier", "Atelier tiers", caNouvelle)
        val nouvelleZone = ZoneConfiguration(
            zoneId = "atelier-nord",
            nom = "Atelier Nord",
            organisations = listOf("org-atelier"),
            gouvernance = GouvernanceZone.ORGANISATION_UNIQUE,
            criticite = NiveauCriticite.STANDARD,
            coordinateurHost = "atelier-coord",
            passerelles = listOf(
                PasserelleEndpoint("gw-atelier-1", EndpointSelector.uniqueEndpoint("gw.atelier.example", 8883), CheminLien.WAN_SANS_VPN, "org-atelier", priorite = 1),
                PasserelleEndpoint("gw-atelier-2", EndpointSelector.uniqueEndpoint("fd00:1234::1", 8883), CheminLien.VPN, "org-atelier", priorite = 2),
            ),
        )
        val regle = RegleTraversee(
            zoneOrigine = "apart-lab",
            zoneDestination = "atelier-nord",
            autoriserDonnees = true,
            autoriserOrdres = false,
            approbationsOrigine = setOf("org-etienne"),
            approbationsDestination = setOf("org-atelier"),
            sujetsAutorises = setOf("*"),
        )
        val etendue = base.ajouterZone(nouvelleZone, nouvelleOrg).ajouterRegle(regle)

        // Aller-retour JSON canonique complet (configuration externe sans code)
        val json = etendue.toJson()
        val relue = ConfigurationFederation.parse(json)
        assertEquals(5, relue.zones.size)
        assertNotNull(relue.zone("atelier-nord"))
        assertEquals(2, relue.zone("atelier-nord")!!.passerelles.size)

        val decision = PolitiqueFederation(relue)
            .evaluerTraversee("apart-lab", "atelier-nord", estOrdre = false, sujet = "questions/bonjour")
        assertTrue(decision is DecisionTraversee.Autorisee)
    }

    @Test
    fun antiBoucleEtLimiteDeSautsEtConscienceDeZoneDansMessage() {
        val traceOk = TraceZone(
            zoneOrigine = "apart-lab",
            zoneDestination = "ffjd",
            chemin = listOf(
                SautPasserelle("apart-lab", "gw-apart-wan", "org-etienne", "2026-12-22T21:00:00Z"),
            ),
            maxSauts = 4,
        )
        assertTrue(traceOk.interZone)
        assertNull(traceOk.verifierCheminPourDestination("ffjd", "gw-ffjd-vpn"))

        // Boucle sur zone déjà visitée
        val boucleZone = traceOk.verifierCheminPourDestination("apart-lab", "gw-autre")
        assertNotNull(boucleZone)
        assertTrue(boucleZone!!.contains("boucle", ignoreCase = true))

        // Boucle sur passerelle déjà traversée
        val boucleGw = traceOk.verifierCheminPourDestination("homelab", "gw-apart-wan")
        assertNotNull(boucleGw)

        // Dépassement du plafond de sauts
        val sature = traceOk.copy(maxSauts = 1)
        val tropDeSauts = sature.verifierCheminPourDestination("ffjd", "gw-ffjd-vpn")
        assertNotNull(tropDeSauts)
        assertTrue(tropDeSauts!!.contains("sauts", ignoreCase = true))

        // Extraction depuis un BusMessage entrant
        val me = Address("agent", "android-user", "inst1")
        val raw = CanonicalJson.compact(
            mapOf(
                "id" to "m1",
                "from" to "claude@ffjd-coord/abc",
                "to" to me.toString(),
                "text" to "état ok",
                "thread" to "supervision/nas",
                "sent_at" to "2026-12-22T21:00:00+00:00",
                "data" to mapOf("federation" to traceOk.toMap()),
            )
        ).toByteArray(Charsets.UTF_8)
        val msg = BusProtocol.parseIncoming(me, "agents/msg/android-user/agent/inst1/agent-ffjd-coord", raw, Instant.parse("2026-12-22T21:00:01Z"))
        assertNotNull(msg)
        assertNotNull(msg!!.traceZone)
        assertEquals("apart-lab", msg.traceZone!!.zoneOrigine)
        assertEquals("ffjd", msg.traceZone!!.zoneDestination)
        assertTrue(msg.traceZone!!.interZone)
        assertFalse(msg.traceZone!!.chemin.isEmpty())
    }

    @Test
    fun ordreSigneMultiZoneVerifiePolitiqueEtCouvreFederationDansLaSignature() {
        val pki = TestPki()
        val issued = pki.client("agent-pixel11pro-ordres")
        val kp = issued.keyPair
        val cert = issued.certificate
        val me = Address("agent", "pixel11pro", "inst1")
        val cfg = configQuatreZones()

        // Refus vers raye (aucune règle)
        var refuse = false
        try {
            val sig = Signature.getInstance("SHA256withECDSA").apply { initSign(kp.private) }
            EtienneOrder.buildPourZone(me, "claude@raye-coord", "Action", "raye", cfg, cert, sig)
        } catch (_: IllegalArgumentException) {
            refuse = true
        }
        assertTrue("ordre vers raye doit être refusé", refuse)

        // Autorisé localement vers apart-lab + signature vérifiable incluant data.federation
        val sigOk = Signature.getInstance("SHA256withECDSA").apply { initSign(kp.private) }
        val payload = EtienneOrder.buildPourZone(me, "claude@agy-cli", "Vérifier NAS", "apart-lab", cfg, cert, sigOk)
        @Suppress("UNCHECKED_CAST")
        val blocSig = payload["signature"] as Map<String, Any?>
        assertTrue(OrderSignature.verifierSignature(payload, blocSig, kp.public, OrderSignature.certSha256(cert)))
        val trace = TraceZone.extraireDepuisData(payload["data"])
        assertNotNull(trace)
        assertEquals("apart-lab", trace!!.zoneDestination)
        val fedPayload = (payload["data"] as Map<*, *>)["federation"] as Map<*, *>
        assertFalse(fedPayload.containsKey("signature_origine_conservee"))
        assertFalse(trace.provenanceVerifiee)
        assertTrue(trace.resumeCourt().contains("provenance non vérifiée"))
    }

    @Test
    fun ajouterZoneRefuseZoneOuOrganisationDejaConnueEtDifferenteSansRienModifier() {
        val base = configQuatreZones()

        // 1. Zone homelab déjà connue (conjointe, 2 orgs) -> tentative de rétrogradation en org unique
        val homelabEcrasee = ZoneConfiguration(
            zoneId = "homelab",
            nom = "Homelab partagé",
            organisations = listOf("org-etienne"),
            gouvernance = GouvernanceZone.ORGANISATION_UNIQUE,
            criticite = NiveauCriticite.STANDARD,
            coordinateurHost = "homelab-coord",
            passerelles = listOf(
                PasserelleEndpoint("gw-homelab-wan", EndpointSelector.uniqueEndpoint("gw.homelab.example", 8883), CheminLien.WAN_SANS_VPN, "org-etienne"),
            ),
        )
        assertRefuseSansModification(base, "gouvernance/organisations homelab") { base.ajouterZone(homelabEcrasee) }

        // 2. Zone raye déjà connue (PRODUCTION_CRITIQUE) -> tentative de baisse de criticité
        val rayeBaissee = base.zone("raye")!!.copy(criticite = NiveauCriticite.STANDARD)
        assertRefuseSansModification(base, "criticité raye") { base.ajouterZone(rayeBaissee) }

        // 3. Zone ffjd déjà connue -> tentative de changement de coordinateur
        val ffjdAutreCoord = base.zone("ffjd")!!.copy(coordinateurHost = "coord-pirate")
        assertRefuseSansModification(base, "coordinateur ffjd") { base.ajouterZone(ffjdAutreCoord) }

        // 4. Nouvelle zone avec organisation déjà connue mais AC différente
        val orgAmiFausseCa = AncreOrganisation("org-ami", "Ami (raye/homelab)", caNouvelle)
        val nouvelleZoneAvecFausseCa = ZoneConfiguration(
            zoneId = "atelier-nord",
            nom = "Atelier Nord",
            organisations = listOf("org-ami"),
            gouvernance = GouvernanceZone.ORGANISATION_UNIQUE,
            criticite = NiveauCriticite.STANDARD,
            coordinateurHost = "atelier-coord",
            passerelles = listOf(
                PasserelleEndpoint("gw-atelier", EndpointSelector.uniqueEndpoint("gw.atelier.example", 8883), CheminLien.WAN_SANS_VPN, "org-ami"),
            ),
        )
        assertRefuseSansModification(base, "AC org-ami") { base.ajouterZone(nouvelleZoneAvecFausseCa, orgAmiFausseCa) }

        // 5. Organisation déjà révoquée -> tentative de réactivation silencieuse
        val baseRevoquee = base.copy(
            organisations = base.organisations.map { if (it.organisationId == "org-famille") it.copy(revoquee = true) else it },
        )
        val orgFamilleNonRevoquee = AncreOrganisation("org-famille", "Famille (ffjd)", caFfjd, revoquee = false)
        val zoneBis = nouvelleZoneAvecFausseCa.copy(
            organisations = listOf("org-famille"),
            passerelles = listOf(
                PasserelleEndpoint("gw-bis", EndpointSelector.uniqueEndpoint("gw.bis.example", 8883), CheminLien.WAN_SANS_VPN, "org-famille"),
            ),
        )
        assertRefuseSansModification(baseRevoquee, "révocation org-famille") {
            baseRevoquee.ajouterZone(zoneBis, orgFamilleNonRevoquee)
        }

        // 6. Zone déjà connue -> tentative de changement de nom ou passerelle
        assertRefuseSansModification(base, "nom ffjd") { base.ajouterZone(base.zone("ffjd")!!.copy(nom = "Autre nom")) }
        assertRefuseSansModification(base, "passerelle ffjd") {
            base.ajouterZone(
                base.zone("ffjd")!!.copy(
                    passerelles = listOf(
                        PasserelleEndpoint("gw-pirate", EndpointSelector.uniqueEndpoint("gw.pirate.example", 8883), CheminLien.WAN_SANS_VPN, "org-famille"),
                    ),
                )
            )
        }

        // 7. Organisation déjà connue -> tentative de changement de nom
        assertRefuseSansModification(base, "nom org-ami") {
            base.ajouterZone(nouvelleZoneAvecFausseCa, AncreOrganisation("org-ami", "Nom usurpé", caAmi))
        }

        // 8. Cas autorisés : nouvelle zone avec org déjà connue identique (insensible à la casse SHA-256)
        val orgEtienneIdentique = AncreOrganisation("org-etienne", "Étienne", caApart.uppercase())
        val nouvelleZoneMemeOrg = ZoneConfiguration(
            zoneId = "annexe",
            nom = "Annexe",
            organisations = listOf("org-etienne"),
            gouvernance = GouvernanceZone.ORGANISATION_UNIQUE,
            criticite = NiveauCriticite.STANDARD,
            coordinateurHost = "annexe-coord",
            passerelles = listOf(
                PasserelleEndpoint("gw-annexe", EndpointSelector.uniqueEndpoint("gw.annexe.example", 8883), CheminLien.WAN_SANS_VPN, "org-etienne"),
            ),
        )
        val etendue = base.ajouterZone(nouvelleZoneMemeOrg, orgEtienneIdentique)
        assertEquals(base.zones.size + 1, etendue.zones.size)
        assertEquals(base.organisations.size, etendue.organisations.size)
        assertEquals(caApart, etendue.organisation("org-etienne")!!.caSha256)

        // 9. Zone déjà connue strictement identique -> inchangée
        val inchangee = base.ajouterZone(base.zone("ffjd")!!, base.organisation("org-famille"))
        assertEquals(base.toJson(), inchangee.toJson())
    }

    private fun assertRefuseSansModification(base: ConfigurationFederation, cas: String, action: () -> ConfigurationFederation) {
        val avant = base.toJson()
        var refuse = false
        try {
            action()
        } catch (_: IllegalArgumentException) {
            refuse = true
        }
        assertTrue("A2 : conflit '$cas' doit être refusé", refuse)
        assertEquals("A2 : '$cas' ne doit rien modifier", avant, base.toJson())
    }

    @Test
    fun traceIgnoreBooleensExpediteurEtAfficheProvenanceNonVerifiee() {
        val dataForgee = mapOf(
            "federation" to mapOf(
                "zone_origine" to "ffjd",
                "zone_destination" to "apart-lab",
                "signature_origine_conservee" to true,
                "chemin" to listOf(
                    mapOf(
                        "zone" to "ffjd",
                        "passerelle" to "gw-ffjd",
                        "organisation" to "org-famille",
                        "attestation_presente" to true,
                    ),
                ),
            ),
        )
        val trace = TraceZone.extraireDepuisData(dataForgee)
        assertNotNull(trace)
        assertFalse("A8 : signature_origine_conservee doit être retiré", trace!!.toMap().containsKey("signature_origine_conservee"))
        assertFalse("A8 : attestation_presente doit être retiré", trace.chemin.single().toMap().containsKey("attestation_presente"))
        assertFalse("A8 : ne doit jamais afficher 'sig. origine' sans vérification", trace.resumeCourt().contains("sig. origine"))
        assertTrue("A8 : doit afficher 'provenance non vérifiée'", trace.resumeCourt().contains("provenance non vérifiée"))

        // EtienneOrder.buildPourZone ne doit plus émettre signature_origine_conservee
        val pki = TestPki()
        val issued = pki.client("agent-pixel11pro-ordres")
        val me = Address("agent", "pixel11pro", "inst1")
        val sig = Signature.getInstance("SHA256withECDSA").apply { initSign(issued.keyPair.private) }
        val payload = EtienneOrder.buildPourZone(me, "claude@agy-cli", "Test", "apart-lab", configQuatreZones(), issued.certificate, sig)
        val dataOrdre = payload["data"] as Map<*, *>
        val fedOrdre = dataOrdre["federation"] as Map<*, *>
        assertFalse("A8 : buildPourZone ne doit plus émettre signature_origine_conservee", fedOrdre.containsKey("signature_origine_conservee"))
    }

    @Test
    fun regleListeSujetsVideRefuseToutEtEtoileExpliciteAutorise() {
        val vide = RegleTraversee(
            zoneOrigine = "apart-lab",
            zoneDestination = "ffjd",
            autoriserDonnees = true,
            sujetsAutorises = emptySet(),
        )
        assertFalse("A10 : liste de sujets vide = rien n'est permis", vide.sujetCorrespond("questions/etat"))
        assertFalse("A10 : liste vide + sujet vide refusé", vide.sujetCorrespond(""))
        assertFalse("A10 : liste vide + sujet null refusé", vide.sujetCorrespond(null))

        val etoile = vide.copy(sujetsAutorises = setOf("*"))
        assertTrue("A10 : '*' explicite autorise tout sujet non vide", etoile.sujetCorrespond("questions/etat"))
        assertFalse("A10 : sujet vide refusé même avec '*'", etoile.sujetCorrespond(""))

        val cfgVide = configQuatreZones().ajouterRegle(
            RegleTraversee(
                zoneOrigine = "apart-lab",
                zoneDestination = "ffjd",
                autoriserDonnees = true,
                approbationsOrigine = setOf("org-etienne"),
                approbationsDestination = setOf("org-famille"),
                sujetsAutorises = emptySet(),
            ),
        )
        val resVide = PolitiqueFederation(cfgVide)
            .evaluerTraversee("apart-lab", "ffjd", estOrdre = false, sujet = "supervision/zabbix")
        assertTrue("A10 : politique avec sujetsAutorises vide doit refuser : $resVide", resVide is DecisionTraversee.Refusee)
    }

    @Test
    fun traceFederationMalFormeeAfficheeProvenanceNonVerifieeJamaisLocale() {
        val me = Address("agent", "pixel11pro", "inst1")
        val casInvalides = listOf<Pair<String, Any?>>(
            "chaine" to "invalide",
            "null" to null,
            "slug invalide" to mapOf("zone_origine" to "../evil", "zone_destination" to "apart-lab"),
            "max_sauts non entier" to mapOf("zone_origine" to "ffjd", "zone_destination" to "apart-lab", "max_sauts" to "dix"),
            "max_sauts hors bornes" to mapOf("zone_origine" to "ffjd", "zone_destination" to "apart-lab", "max_sauts" to 99),
            "chemin non liste" to mapOf("zone_origine" to "ffjd", "zone_destination" to "apart-lab", "chemin" to "nope"),
            "saut mal formé" to mapOf(
                "zone_origine" to "ffjd",
                "zone_destination" to "apart-lab",
                "chemin" to listOf(
                    mapOf("zone" to "ffjd", "passerelle" to "gw-ffjd", "organisation" to "org-famille"),
                    mapOf("zone" to "ffjd"),
                ),
            ),
            "horodatage non texte" to mapOf(
                "zone_origine" to "ffjd",
                "zone_destination" to "apart-lab",
                "chemin" to listOf(
                    mapOf("zone" to "ffjd", "passerelle" to "gw-ffjd", "organisation" to "org-famille", "horodatage" to 123),
                ),
            ),
        )
        for ((nom, fed) in casInvalides) {
            val raw = CanonicalJson.compact(
                mapOf(
                    "id" to "m-bad",
                    "from" to "evil@autre/1",
                    "to" to me.toString(),
                    "text" to "salut",
                    "thread" to "t1",
                    "sent_at" to "2026-12-22T21:00:00+00:00",
                    "data" to mapOf("federation" to fed),
                )
            ).toByteArray(Charsets.UTF_8)
            val msg = BusProtocol.parseIncoming(me, "agents/msg/pixel11pro/agent/inst1/agent-autre", raw, Instant.parse("2026-12-22T21:00:01Z"))
            assertNotNull("cas '$nom' : message non null", msg)
            assertNull("cas '$nom' : pas de TraceZone valide fabriquée", msg!!.traceZone)
            val resume = msg.resumeZone()
            assertNotNull("A11 ($nom) : ne doit jamais être affiché comme local", resume)
            assertTrue("A11 ($nom) : doit afficher 'provenance non vérifiée', reçu : $resume", resume!!.contains("provenance non vérifiée"))
        }

        // Message réellement local (sans clé 'federation') : aucun libellé inter-zone.
        val rawLocal = CanonicalJson.compact(
            mapOf(
                "id" to "m-local",
                "from" to "claude@agy-cli/1",
                "to" to me.toString(),
                "text" to "bonjour",
                "thread" to "t2",
                "sent_at" to "2026-12-22T21:00:00+00:00",
                "data" to mapOf("note" to "locale"),
            )
        ).toByteArray(Charsets.UTF_8)
        val msgLocal = BusProtocol.parseIncoming(me, "agents/msg/pixel11pro/agent/inst1/agent-agy-cli", rawLocal, Instant.parse("2026-12-22T21:00:01Z"))
        assertNotNull(msgLocal)
        assertNull(msgLocal!!.resumeZone())
    }
}
