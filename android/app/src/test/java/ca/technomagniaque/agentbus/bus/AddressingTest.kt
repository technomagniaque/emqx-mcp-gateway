package ca.technomagniaque.agentbus.bus

import ca.technomagniaque.agentbus.bus.TestVectors.list
import ca.technomagniaque.agentbus.bus.TestVectors.obj
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import java.time.Instant

/** Comparaison avec `addressing.py` et `transport.dumps` (vecteurs produits par Python). */
class AddressingTest {
    private val v = obj(TestVectors.load("vecteurs-adresses.json"))

    @Test
    fun analyseDesAdresses() {
        for (c in list(v["parse"]).map { obj(it) }) {
            val input = c["in"] as String
            if (c["error"] == true) {
                try { Addressing.parseAddress(input); fail("erreur attendue pour '$input'") } catch (_: AddressError) {}
            } else {
                assertEquals(input, c["out"], Addressing.parseAddress(input).toString())
            }
        }
    }

    @Test
    fun topics() {
        val me = Addressing.parseAddress("agent@tel-1.example/a1b2c3")
        assertEquals(list(v["inbox"]), Addressing.inboxTopics("agents", me))
        assertEquals(v["message_topic"], Addressing.messageTopic("agents", Addressing.parseAddress("controleur@coord.example"), "anonymous"))
        assertEquals(v["presence_topic"], Addressing.presenceTopic("agents", me))
    }

    @Test
    fun chargeCompacteCommeTransportDumps() {
        val c = obj(v["compact"])
        val payload = obj(c["payload"])
        val (_, built) = BusProtocol.buildMessage(
            Address("agent", "tel-1.example", "a1b2c3"), "controleur@coord.example", payload["text"] as String,
            now = Instant.parse("2026-12-09T02:00:00Z"), id = "m1",
        )
        assertEquals(c["json"], CanonicalJson.compact(built))
    }

    @Test
    fun filtresMqtt() {
        assertTrue(Addressing.topicMatches("agents/msg/tel-1.example/agent/+/+", "agents/msg/tel-1.example/agent/x/anonymous"))
        assertFalse(Addressing.topicMatches("agents/msg/tel-1.example/agent/+/+", "agents/msg/tel-1.example/agent/x"))
        assertTrue(Addressing.topicMatches("agents/#", "agents/presence/a/b/c"))
    }

    @Test
    fun lectureDUnMessageEntrant() {
        val me = Address("agent", "tel-1.example", "a1b2c3")
        val raw = """{"id":"q1","from":"controleur@coord.example/52b436","to":"agent@tel-1.example/*","text":"salut","thread":"t","reply_to":null,"data":null,"sent_at":"2026-12-09T02:00:00+00:00","signature":{"v":1}}"""
        val m = BusProtocol.parseIncoming(me, "agents/msg/tel-1.example/agent/*/agent-coord-example", raw.toByteArray())!!
        assertEquals("salut", m.text)
        assertEquals("agent-coord-example", m.senderAccount)
        assertTrue(m.signaturePresente)
        assertFalse(m.signatureVerifiee)
        assertEquals(" [signature non vérifiée]", m.etiquetteSignature())
        val propre = """{"id":"q2","from":"agent@tel-1.example/a1b2c3","text":"écho"}"""
        assertEquals(null, BusProtocol.parseIncoming(me, "agents/msg/*/*/*/anonymous", propre.toByteArray()))
    }
}
