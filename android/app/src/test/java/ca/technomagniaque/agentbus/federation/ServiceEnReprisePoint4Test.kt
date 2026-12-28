package ca.technomagniaque.agentbus.federation

import ca.technomagniaque.agentbus.bus.CanonicalJson
import ca.technomagniaque.agentbus.crypto.CertificateChainValidator
import ca.technomagniaque.agentbus.mqtt.BusClient
import ca.technomagniaque.agentbus.mqtt.BusState
import ca.technomagniaque.agentbus.mqtt.InternetAvailability
import ca.technomagniaque.agentbus.tls.TestPki
import com.hivemq.client.mqtt.MqttClientState
import com.hivemq.client.mqtt.datatypes.MqttTopic
import com.hivemq.client.mqtt.mqtt5.Mqtt5AsyncClient
import com.hivemq.client.mqtt.mqtt5.message.publish.Mqtt5Publish
import com.hivemq.client.mqtt.mqtt5.message.publish.Mqtt5PublishBuilder
import com.hivemq.client.mqtt.mqtt5.message.publish.Mqtt5PublishResult
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.asn1.x509.BasicConstraints
import org.bouncycastle.asn1.x509.ExtendedKeyUsage
import org.bouncycastle.asn1.x509.Extension
import org.bouncycastle.asn1.x509.KeyPurposeId
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.lang.reflect.Proxy
import java.math.BigInteger
import java.security.SecureRandom
import java.security.Signature
import java.time.Instant
import java.util.Date
import java.util.concurrent.CompletableFuture

/**
 * Point 4 (`service_en_reprise`, contrat origin/feat/inscription-service 1000af4) :
 * - `service_en_reprise` appartient à `AvisRefusPasserelle.PASSAGERS` ;
 * - un refus passager (`service_en_reprise`) conserve le message envoyé en file d'attente
 *   (`BusState.messagesEnAttenteIds`) et permet son ré-envoi ultérieur ;
 * - un refus définitif (absent de `PASSAGERS`) retire le message de la file d'attente.
 */
class ServiceEnReprisePoint4Test {

    @Test
    fun avisServiceEnRepriseEstPassagerAvecMessageLisible() {
        val passager = AvisRefusPasserelle("msg-rep-1", "service_en_reprise", "service en reprise")
        val msgPassager = passager.messageLisible()
        assertTrue(
            "messageLisible doit mentionner la reprise, refus passager et le maintien en attente : $msgPassager",
            msgPassager.contains("reprise", ignoreCase = true) &&
                msgPassager.contains("passager", ignoreCase = true) &&
                msgPassager.contains("attente", ignoreCase = true),
        )

        val attendus = setOf(
            "file_pleine",
            "debit_depasse",
            "droits_absents",
            "droits_refuses",
            "identifiant_non_attribue",
            "identifiant_indetermine",
            "cle_ordres_inconnue",
            "destinataire_refuse",
            "service_en_reprise",
        )
        assertEquals(attendus, AvisRefusPasserelle.PASSAGERS)
        assertTrue(passager.estPassager())
        val definitif = AvisRefusPasserelle("msg-def-1", "signature_invalide", "signature fausse")
        assertFalse(definitif.estPassager())
    }

    @Test
    fun messageResteEnAttenteSurServiceEnRepriseEtEstRetireSurRefusDefinitif() {
        val caApp = TestPki("CA App", "Org A")
        val caHl = TestPki("CA HL", "Org A")
        val machine = "mob-point4"
        val cnTel = "telephone-$machine"
        val kpTel = TestPki.ecKeyPair()
        val nowMs = System.currentTimeMillis()
        val certTel = JcaX509CertificateConverter().getCertificate(
            JcaX509v3CertificateBuilder(
                X500Name.getInstance(caApp.caCert.subjectX500Principal.encoded),
                BigInteger(64, SecureRandom()),
                Date(nowMs - 60_000),
                Date(nowMs + 86_400_000L),
                X500Name("CN=$cnTel, OU=serveur-g"),
                kpTel.public,
            ).apply {
                addExtension(Extension.basicConstraints, true, BasicConstraints(false))
                addExtension(Extension.extendedKeyUsage, false, ExtendedKeyUsage(KeyPurposeId.id_kp_clientAuth))
            }.build(JcaContentSignerBuilder("SHA256withECDSA").build(caApp.caKeys.private)),
        )
        val zone = MaZone(
            zoneId = "zone-a",
            nomZone = "Zone A",
            organisationId = "organisation-a",
            nomOrganisation = "Org A",
            caPem = CertificateChainValidator.toPem(listOf(caApp.caCert)),
            caSha256 = CertificateChainValidator.sha256Certificat(caApp.caCert),
            identiteMachine = machine,
            serveurInscriptionUrl = "https://join.exemple.org:8443",
            groupe = RattachementGroupe("serveur-g", TypeControleur.SOUS_CONTROLEUR, "claude@serveur-g"),
            criticite = NiveauCriticite.STANDARD,
            acces = listOf(AccesPasserelle("gw1.exemple.org", 8883)),
            inscritLe = Instant.now().toString(),
            confianceJson = TestPki.confianceJsonPourTest("organisation-a", "zone-a", "claude@serveur-a", "standard", caApp.caCert, caHl.caCert),
            controleurGroupe = "claude@serveur-g",
        )

        val publications = mutableListOf<Pair<String, ByteArray>>()
        val fakeResult = Proxy.newProxyInstance(
            Mqtt5PublishResult::class.java.classLoader,
            arrayOf(Mqtt5PublishResult::class.java),
        ) { _, m, _ -> if (m.name == "getError") java.util.Optional.empty<Throwable>() else null } as Mqtt5PublishResult

        var curTopic = ""
        var curPayload = ByteArray(0)
        val fakeSend = Proxy.newProxyInstance(
            Mqtt5PublishBuilder.Send.Complete::class.java.classLoader,
            arrayOf(Mqtt5PublishBuilder.Send.Complete::class.java),
        ) { proxy, m, args ->
            when (m.name) {
                "topic" -> { curTopic = args!![0].toString(); proxy }
                "payload" -> { curPayload = (args!![0] as ByteArray).copyOf(); proxy }
                "retain", "qos", "messageExpiryInterval" -> proxy
                "send" -> {
                    publications += curTopic to curPayload.copyOf()
                    CompletableFuture.completedFuture(fakeResult)
                }
                else -> proxy
            }
        } as Mqtt5PublishBuilder.Send.Complete<*>

        val fakeClient = Proxy.newProxyInstance(
            Mqtt5AsyncClient::class.java.classLoader,
            arrayOf(Mqtt5AsyncClient::class.java),
        ) { _, m, _ ->
            when (m.name) {
                "publishWith" -> fakeSend
                "getState" -> MqttClientState.CONNECTED
                "disconnect" -> CompletableFuture.completedFuture(null)
                else -> null
            }
        } as Mqtt5AsyncClient

        var etat = BusState()
        val client = BusClient(
            ca = zone.caCertificate(),
            identiteMachine = zone.identiteMachine,
            instance = "inst1",
            listener = { etat = it },
            candidates = { emptyList() },
            internet = { InternetAvailability.Unavailable("test") },
            zone = zone,
            signataireTls = {
                certTel to Signature.getInstance("SHA256withECDSA").apply { initSign(kpTel.private) }
            },
        )
        client.attacherClientPourTest(fakeClient)

        assertTrue(client.send("agent@srv", "message en reprise"))
        val pubEnveloppe = publications.last()
        val envObj = CanonicalJson.parseStrictObject(String(pubEnveloppe.second, Charsets.UTF_8))
        val corpsObj = CanonicalJson.parseStrictObject(envObj["corps"] as String)
        val msgId = corpsObj["id"] as String
        assertNotNull(msgId)

        assertTrue(
            "le message envoyé doit être suivi dans messagesEnAttenteIds",
            etat.messagesEnAttenteIds.contains(msgId),
        )

        val attenduNomMqtt = "OU=serveur-g,CN=$cnTel"
        fun livrerAvis(code: String, raison: String) {
            val avisJson = """{"v":1,"avis":{"id":"$msgId","code":"$code","raison":"$raison"}}""".toByteArray()
            val fauxMsg = Proxy.newProxyInstance(
                Mqtt5Publish::class.java.classLoader,
                arrayOf(Mqtt5Publish::class.java),
            ) { _, method, _ ->
                when (method.name) {
                    "getTopic" -> MqttTopic.of("federation/v1/descente/$attenduNomMqtt")
                    "getPayloadAsBytes" -> avisJson
                    else -> null
                }
            } as Mqtt5Publish
            client.traiterPublicationPourTest(fauxMsg, "organisation-a/passerelle-gw1")
        }

        // 1) Refus passager service_en_reprise -> reste en file d'attente et se représente
        livrerAvis("service_en_reprise", "service en reprise")
        assertEquals("service_en_reprise", etat.dernierAvisRefus?.code)
        assertTrue(
            "après service_en_reprise (passager), le message doit rester dans messagesEnAttenteIds",
            etat.messagesEnAttenteIds.contains(msgId),
        )

        val nbAvantReenvoi = publications.size
        val reenvoyes = client.representerEnAttentePourTest()
        assertEquals(1, reenvoyes)
        assertEquals(nbAvantReenvoi + 1, publications.size)
        assertEquals(pubEnveloppe.first, publications.last().first)
        assertEquals(String(pubEnveloppe.second, Charsets.UTF_8), String(publications.last().second, Charsets.UTF_8))

        // 2) Refus définitif -> retiré de la file d'attente
        livrerAvis("signature_invalide", "signature fausse")
        assertEquals("signature_invalide", etat.dernierAvisRefus?.code)
        assertFalse(
            "après un refus définitif, le message doit être retiré de messagesEnAttenteIds",
            etat.messagesEnAttenteIds.contains(msgId),
        )
    }
}
