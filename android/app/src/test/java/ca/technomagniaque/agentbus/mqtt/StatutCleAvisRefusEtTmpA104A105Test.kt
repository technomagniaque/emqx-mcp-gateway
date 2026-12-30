package ca.technomagniaque.agentbus.mqtt

import android.content.Context
import androidx.test.core.app.ApplicationProvider
import ca.technomagniaque.agentbus.bus.CanonicalJson
import ca.technomagniaque.agentbus.crypto.CertificateChainValidator
import ca.technomagniaque.agentbus.federation.AccesPasserelle
import ca.technomagniaque.agentbus.federation.LectureStricteProtocole
import ca.technomagniaque.agentbus.federation.MaZone
import ca.technomagniaque.agentbus.federation.NiveauCriticite
import ca.technomagniaque.agentbus.federation.RattachementGroupe
import ca.technomagniaque.agentbus.federation.TypeControleur
import ca.technomagniaque.agentbus.tls.TestPki
import com.hivemq.client.mqtt.MqttClientState
import com.hivemq.client.mqtt.datatypes.MqttTopic
import com.hivemq.client.mqtt.mqtt5.Mqtt5AsyncClient
import com.hivemq.client.mqtt.mqtt5.message.publish.Mqtt5Publish
import com.hivemq.client.mqtt.mqtt5.message.publish.Mqtt5PublishBuilder
import com.hivemq.client.mqtt.mqtt5.message.publish.Mqtt5PublishResult
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import java.io.File
import java.lang.reflect.Proxy
import java.time.Instant
import java.util.concurrent.CompletableFuture

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35])
class StatutCleAvisRefusEtTmpA104A105Test {

    private fun creerZone(machine: String = "mob-a104"): MaZone {
        val caApp = TestPki("CA App", "Org A")
        val caHl = TestPki("CA HL", "Org A")
        return MaZone(
            zoneId = "zone-a",
            nomZone = "Zone A",
            organisationId = "organisation-a",
            nomOrganisation = "Org A",
            caPem = CertificateChainValidator.toPem(listOf(caApp.caCert)),
            caSha256 = CertificateChainValidator.sha256Certificat(caApp.caCert),
            identiteMachine = machine,
            serveurInscriptionUrl = "https://join.exemple.org:8443",
            groupe = RattachementGroupe("principal", TypeControleur.PRINCIPAL, "claude@serveur-a"),
            criticite = NiveauCriticite.STANDARD,
            acces = listOf(AccesPasserelle("gw.exemple.org", 8883)),
            inscritLe = "2026-12-20T00:00:00Z",
            confianceJson = TestPki.confianceJsonPourTest("organisation-a", "zone-a", "claude@serveur-a", "standard", caApp.caCert, caHl.caCert),
        )
    }

    private fun mockClientConnecte(): Mqtt5AsyncClient {
        val futOk = CompletableFuture<Mqtt5PublishResult>()
        val builder = Proxy.newProxyInstance(
            Mqtt5PublishBuilder.Send.Complete::class.java.classLoader,
            arrayOf(Mqtt5PublishBuilder.Send.Complete::class.java),
        ) { proxy, m, _ ->
            if (m.name == "send") futOk else proxy
        } as Mqtt5PublishBuilder.Send.Complete<*>
        return Proxy.newProxyInstance(
            Mqtt5AsyncClient::class.java.classLoader,
            arrayOf(Mqtt5AsyncClient::class.java),
        ) { _, m, _ ->
            when (m.name) {
                "publishWith" -> builder
                "getState" -> MqttClientState.CONNECTED
                "disconnect" -> CompletableFuture.completedFuture(null)
                else -> null
            }
        } as Mqtt5AsyncClient
    }

    private fun fauxPublish(topic: String, json: String): Mqtt5Publish =
        Proxy.newProxyInstance(
            Mqtt5Publish::class.java.classLoader,
            arrayOf(Mqtt5Publish::class.java),
        ) { _, m, _ ->
            when (m.name) {
                "getTopic" -> MqttTopic.of(topic)
                "getPayloadAsBytes" -> json.toByteArray(Charsets.UTF_8)
                else -> null
            }
        } as Mqtt5Publish

    private fun payloadOrdre(id: String): Map<String, Any?> = linkedMapOf(
        "v" to 1,
        "corps" to CanonicalJson.compact(
            linkedMapOf(
                "id" to id,
                "expire" to LectureStricteProtocole.ecrireDateUtc(Instant.now().plusSeconds(300)),
            ),
        ),
        "signature" to linkedMapOf("cert_pem" to "s", "sig" to "s"),
        "chemin" to emptyList<Any>(),
    )

    @Test
    fun a104_avisDefinitifSuiviDePrisNeRendJamaisCleAccepteeMaisRejeuFaitException() {
        val zone = creerZone()
        val client = BusClient(
            ca = zone.caCertificate(),
            identiteMachine = zone.identiteMachine,
            instance = "i-a104",
            listener = {},
            candidates = { emptyList() },
            internet = { InternetAvailability.Unavailable("test") },
            zone = zone,
        )
        client.attacherClientPourTest(mockClientConnecte())
        val topicDescente = "federation/v1/descente/OU=principal,CN=${zone.cnCertificat}"

        // 1) Ordre refusé pour signature invalide : passerelle envoie avis `signature_invalide` puis `pris`.
        client.sendSignedOrder(payloadOrdre("ord-a104-sig-fausse")) {}
        assertEquals(StatutCleOrdresTelephone.PAS_ENCORE_ESSAYEE, client.etatActuel().statutCleOrdres)

        client.traiterPublicationPourTest(
            fauxPublish(topicDescente, """{"v":1,"avis":{"id":"ord-a104-sig-fausse","code":"signature_invalide","raison":"signature fausse"}}"""),
            "organisation-a/passerelle-gw1",
        )
        client.traiterPublicationPourTest(
            fauxPublish(topicDescente, """{"v":1,"pris":["organisation-a/zone-a/ord-a104-sig-fausse"]}"""),
            "organisation-a/passerelle-gw1",
        )
        assertEquals(
            "A104 : avis signature_invalide suivi de pris ne doit pas passer la clé à ACCEPTEE",
            StatutCleOrdresTelephone.PAS_ENCORE_ESSAYEE,
            client.etatActuel().statutCleOrdres,
        )

        // 2) Même scénario depuis l'état EN_ATTENTE_ACCORD (`cle_ordres_inconnue`) -> un autre ordre avec `certificat_revoque` + `pris`
        client.sendSignedOrder(payloadOrdre("ord-a104-attente")) {}
        client.traiterPublicationPourTest(
            fauxPublish(topicDescente, """{"v":1,"avis":{"id":"ord-a104-attente","code":"cle_ordres_inconnue","raison":"en attente"}}"""),
            "organisation-a/passerelle-gw1",
        )
        assertEquals(StatutCleOrdresTelephone.EN_ATTENTE_ACCORD, client.etatActuel().statutCleOrdres)

        client.sendSignedOrder(payloadOrdre("ord-a104-rev")) {}
        client.traiterPublicationPourTest(
            fauxPublish(topicDescente, """{"v":1,"avis":{"id":"ord-a104-rev","code":"certificat_revoque","raison":"revoque"}}"""),
            "organisation-a/passerelle-gw1",
        )
        client.traiterPublicationPourTest(
            fauxPublish(topicDescente, """{"v":1,"pris":["organisation-a/zone-a/ord-a104-rev"]}"""),
            "organisation-a/passerelle-gw1",
        )
        assertEquals(
            "A104 : avis certificat_revoque suivi de pris ne doit pas changer EN_ATTENTE_ACCORD",
            StatutCleOrdresTelephone.EN_ATTENTE_ACCORD,
            client.etatActuel().statutCleOrdres,
        )

        // 3) Exception `rejeu` : l'ordre était déjà pris -> suivi de `pris` (ou sur avis `rejeu`), la clé passe ACCEPTEE.
        client.sendSignedOrder(payloadOrdre("ord-a104-rejeu")) {}
        client.traiterPublicationPourTest(
            fauxPublish(topicDescente, """{"v":1,"avis":{"id":"ord-a104-rejeu","code":"rejeu","raison":"déjà reçu"}}"""),
            "organisation-a/passerelle-gw1",
        )
        client.traiterPublicationPourTest(
            fauxPublish(topicDescente, """{"v":1,"pris":["organisation-a/zone-a/ord-a104-rejeu"]}"""),
            "organisation-a/passerelle-gw1",
        )
        assertEquals(
            "A104 : avis rejeu + pris doit passer la clé à ACCEPTEE",
            StatutCleOrdresTelephone.ACCEPTEE,
            client.etatActuel().statutCleOrdres,
        )
    }

    @Test
    fun a105_effacerRegistreAntiRejeu_effaceAussiTmpBoiteEtRejeu() {
        val ctx = ApplicationProvider.getApplicationContext<Context>()
        val boite = File(ctx.filesDir, "agentbus-boite-et-rejeu.json").apply { writeText("{}") }
        val boiteTmp = File(ctx.filesDir, "agentbus-boite-et-rejeu.json.tmp").apply { writeText("{secret}") }
        val rejeu = File(ctx.filesDir, "agentbus-boite-et-rejeu.json.rejeu").apply { writeText("k\t1\n") }
        val rejeuTmp = File(ctx.filesDir, "agentbus-boite-et-rejeu.json.rejeu.tmp").apply { writeText("k\t1\n") }

        assertTrue(BusService.effacerRegistreAntiRejeu(ctx))
        assertFalse(boite.exists())
        assertFalse("A105 : le .tmp de la boîte doit être effacé", boiteTmp.exists())
        assertFalse(rejeu.exists())
        assertFalse(rejeuTmp.exists())
    }
}
