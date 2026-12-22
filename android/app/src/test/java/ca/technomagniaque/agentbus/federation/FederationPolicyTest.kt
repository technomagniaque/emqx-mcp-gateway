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
                SautPasserelle("apart-lab", "gw-apart-wan", "org-etienne", "2026-12-22T21:00:00Z", attestationPresente = true),
            ),
            maxSauts = 4,
            signatureOrigineConservee = true,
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
        assertTrue(trace.signatureOrigineConservee)
    }
}
