package ca.technomagniaque.agentbus.mqtt

import ca.technomagniaque.agentbus.bus.Address
import ca.technomagniaque.agentbus.bus.BusProtocol
import ca.technomagniaque.agentbus.crypto.CertificateChainValidator
import ca.technomagniaque.agentbus.federation.AccesPasserelle
import ca.technomagniaque.agentbus.federation.MaZone
import ca.technomagniaque.agentbus.federation.NiveauCriticite
import ca.technomagniaque.agentbus.federation.RattachementGroupe
import ca.technomagniaque.agentbus.federation.TypeControleur
import ca.technomagniaque.agentbus.tls.TestPki
import com.hivemq.client.mqtt.mqtt5.Mqtt5AsyncClient
import com.hivemq.client.mqtt.mqtt5.message.publish.Mqtt5Publish
import com.hivemq.client.mqtt.mqtt5.message.publish.Mqtt5PublishBuilder
import com.hivemq.client.mqtt.mqtt5.message.publish.Mqtt5PublishResult
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.lang.reflect.Proxy
import java.time.Instant
import java.util.concurrent.CompletableFuture

/**
 * Vérifie la présence `1` / `0` sur la passerelle (§ 5) et la reconnaissance sans erreur
 * des annonces de révocations en attendant leur application complète.
 */
class PresenceEtRevocationsTest {

    private fun creerZoneTest(): MaZone {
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
    fun presencePasserellePublieUnEtTestamentZero() {
        val zone = creerZoneTest()
        val publications = mutableListOf<Triple<String, ByteArray, Boolean>>()
        val fakeResult = Proxy.newProxyInstance(
            Mqtt5PublishResult::class.java.classLoader,
            arrayOf(Mqtt5PublishResult::class.java),
        ) { _, method, _ ->
            when (method.name) {
                "getError" -> java.util.Optional.empty<Throwable>()
                else -> null
            }
        } as Mqtt5PublishResult

        var curTopic = ""
        var curPayload = ByteArray(0)
        var curRetain = false
        val fakeSend = Proxy.newProxyInstance(
            Mqtt5PublishBuilder.Send.Complete::class.java.classLoader,
            arrayOf(Mqtt5PublishBuilder.Send.Complete::class.java),
        ) { proxy, method, args ->
            when (method.name) {
                "topic" -> { curTopic = args!![0].toString(); proxy }
                "payload" -> { curPayload = (args!![0] as ByteArray).copyOf(); proxy }
                "retain" -> { curRetain = args!![0] as Boolean; proxy }
                "qos", "messageExpiryInterval" -> proxy
                "send" -> {
                    publications += Triple(curTopic, curPayload.copyOf(), curRetain)
                    CompletableFuture.completedFuture(fakeResult)
                }
                else -> proxy
            }
        } as Mqtt5PublishBuilder.Send.Complete<*>

        val fakeClient = Proxy.newProxyInstance(
            Mqtt5AsyncClient::class.java.classLoader,
            arrayOf(Mqtt5AsyncClient::class.java),
        ) { _, method, _ ->
            when (method.name) {
                "publishWith" -> fakeSend
                "getState" -> com.hivemq.client.mqtt.MqttClientState.CONNECTED
                "disconnect" -> CompletableFuture.completedFuture(null)
                else -> null
            }
        } as Mqtt5AsyncClient

        val client = BusClient(
            ca = zone.caCertificate(),
            identiteMachine = zone.identiteMachine,
            instance = "inst1",
            listener = {},
            candidates = { emptyList() },
            internet = { InternetAvailability.Unavailable("test") },
            zone = zone,
        )
        client.attacherClientPourTest(fakeClient)

        client.publishPresence("en ligne")
        assertEquals(1, publications.size)
        assertEquals("federation/v1/presence/OU=principal,CN=${zone.cnCertificat}", publications[0].first)
        assertTrue("la présence doit être retenue", publications[0].third)
        assertArrayEquals(
            "la présence sur la passerelle doit valoir exactement '1 pris' (reçu : '${String(publications[0].second, Charsets.UTF_8)}')",
            "1 pris".toByteArray(Charsets.UTF_8),
            publications[0].second,
        )

        client.disconnectAndWait(2_000L)
        val depart = publications.last()
        assertEquals("federation/v1/presence/OU=principal,CN=${zone.cnCertificat}", depart.first)
        assertTrue("le départ doit être retenu", depart.third)
        assertArrayEquals(
            "le départ sur la passerelle doit valoir exactement '0' (reçu : '${String(depart.second, Charsets.UTF_8)}')",
            "0".toByteArray(Charsets.UTF_8),
            depart.second,
        )

        // Vérifie aussi que le testament (will) de zone vaut exactement '0'.
        assertArrayEquals("0".toByteArray(Charsets.UTF_8), client.chargePresenceDepart())
    }

    @Test
    fun listeRevocationsEstReconnueSansErreurDansUneZone() {
        val zone = creerZoneTest()
        val me = Address("agent", zone.identiteMachine, "inst1")
        var erreur: String? = null
        val res = BusProtocol.parseIncoming(
            me = me,
            topic = "federation/v1/descente/${zone.cnCertificat}",
            payload = """{"v":1,"revocations":[]}""".toByteArray(Charsets.UTF_8),
            zone = zone,
            confiance = zone.confianceLocale(),
            onRejetEnveloppe = { erreur = "${it.code}: ${it.message}" },
        )
        assertNull("la liste de révocations n'est pas un message de boîte de réception", res)
        assertNull("la liste de révocations ne doit pas remonter d'erreur (reçu : $erreur)", erreur)
    }
}
