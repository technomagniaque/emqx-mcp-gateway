package ca.technomagniaque.agentbus.federation

import ca.technomagniaque.agentbus.bus.Address
import ca.technomagniaque.agentbus.bus.BusProtocol
import ca.technomagniaque.agentbus.bus.CanonicalJson
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.time.Instant

/** Tests de lecture de trace inter-zones (boucles, A8, A11). */
class MetadonneesTraverseeTest {

    @Test
    fun antiBoucleEtLimiteDeSautsEtConscienceDeZoneDansMessage() {
        val traceOk = TraceZone(
            zoneOrigine = "zone-a",
            zoneDestination = "zone-b",
            chemin = listOf(
                SautPasserelle("zone-a", "gw-zone-a", "org-a", "2026-12-22T21:00:00Z"),
            ),
            maxSauts = 4,
        )
        assertTrue(traceOk.interZone)
        assertNull(traceOk.verifierCheminPourDestination("zone-b", "gw-zone-b"))

        val boucleZone = traceOk.verifierCheminPourDestination("zone-a", "gw-autre")
        assertNotNull(boucleZone)
        assertTrue(boucleZone!!.contains("boucle", ignoreCase = true))

        val boucleGw = traceOk.verifierCheminPourDestination("zone-c", "gw-zone-a")
        assertNotNull(boucleGw)

        val sature = traceOk.copy(maxSauts = 1)
        val tropDeSauts = sature.verifierCheminPourDestination("zone-b", "gw-zone-b")
        assertNotNull(tropDeSauts)
        assertTrue(tropDeSauts!!.contains("sauts", ignoreCase = true))

        val me = Address("agent", "telephone-test", "inst1")
        val raw = CanonicalJson.compact(
            mapOf(
                "id" to "m1",
                "from" to "agent@zone-b/abc",
                "to" to me.toString(),
                "text" to "état ok",
                "thread" to "supervision/etat",
                "sent_at" to "2026-12-22T21:00:00+00:00",
                "data" to mapOf("federation" to traceOk.toMap()),
            )
        ).toByteArray(Charsets.UTF_8)
        val msg = BusProtocol.parseIncoming(me, "agents/msg/telephone-test/agent/inst1/connecteur-zone-a", raw, Instant.parse("2026-12-22T21:00:01Z"))
        assertNotNull(msg)
        assertNotNull(msg!!.traceZone)
        assertEquals("zone-a", msg.traceZone!!.zoneOrigine)
        assertEquals("zone-b", msg.traceZone!!.zoneDestination)
        assertTrue(msg.traceZone!!.interZone)
        assertFalse(msg.traceZone!!.chemin.isEmpty())
        assertFalse(msg.traceZone!!.provenanceVerifiee)
    }

    @Test
    fun traceIgnoreBooleensExpediteurEtAfficheProvenanceNonVerifiee() {
        val dataForgee = mapOf(
            "federation" to mapOf(
                "zone_origine" to "zone-b",
                "zone_destination" to "zone-a",
                "signature_origine_conservee" to true,
                "chemin" to listOf(
                    mapOf(
                        "zone" to "zone-b",
                        "passerelle" to "gw-zone-b",
                        "organisation" to "org-b",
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
    }

    @Test
    fun traceFederationMalFormeeAfficheeProvenanceNonVerifieeJamaisLocale() {
        val me = Address("agent", "telephone-test", "inst1")
        val casInvalides = listOf<Pair<String, Any?>>(
            "chaine" to "invalide",
            "null" to null,
            "slug invalide" to mapOf("zone_origine" to "../evil", "zone_destination" to "zone-a"),
            "max_sauts non entier" to mapOf("zone_origine" to "zone-b", "zone_destination" to "zone-a", "max_sauts" to "dix"),
            "max_sauts hors bornes" to mapOf("zone_origine" to "zone-b", "zone_destination" to "zone-a", "max_sauts" to 99),
            "chemin non liste" to mapOf("zone_origine" to "zone-b", "zone_destination" to "zone-a", "chemin" to "nope"),
            "saut mal formé" to mapOf(
                "zone_origine" to "zone-b",
                "zone_destination" to "zone-a",
                "chemin" to listOf(
                    mapOf("zone" to "zone-b", "passerelle" to "gw-zone-b", "organisation" to "org-b"),
                    mapOf("zone" to "zone-b"),
                ),
            ),
            "horodatage non texte" to mapOf(
                "zone_origine" to "zone-b",
                "zone_destination" to "zone-a",
                "chemin" to listOf(
                    mapOf("zone" to "zone-b", "passerelle" to "gw-zone-b", "organisation" to "org-b", "horodatage" to 123),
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
            val msg = BusProtocol.parseIncoming(me, "agents/msg/telephone-test/agent/inst1/autre", raw, Instant.parse("2026-12-22T21:00:01Z"))
            assertNotNull("cas '$nom' : message non null", msg)
            assertNull("cas '$nom' : pas de TraceZone valide fabriquée", msg!!.traceZone)
            val resume = msg.resumeZone()
            assertNotNull("A11 ($nom) : ne doit jamais être affiché comme local", resume)
            assertTrue("A11 ($nom) : doit afficher 'provenance non vérifiée', reçu : $resume", resume!!.contains("provenance non vérifiée"))
        }

        val rawLocal = CanonicalJson.compact(
            mapOf(
                "id" to "m-local",
                "from" to "pair@zone-a/1",
                "to" to me.toString(),
                "text" to "bonjour",
                "thread" to "t2",
                "sent_at" to "2026-12-22T21:00:00+00:00",
                "data" to mapOf("note" to "locale"),
            )
        ).toByteArray(Charsets.UTF_8)
        val msgLocal = BusProtocol.parseIncoming(me, "agents/msg/telephone-test/agent/inst1/pair", rawLocal, Instant.parse("2026-12-22T21:00:01Z"))
        assertNotNull(msgLocal)
        assertNull(msgLocal!!.resumeZone())
    }
}
