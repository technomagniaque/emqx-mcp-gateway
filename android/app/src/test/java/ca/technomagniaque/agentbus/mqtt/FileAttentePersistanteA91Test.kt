package ca.technomagniaque.agentbus.mqtt

import androidx.work.testing.WorkManagerTestInitHelper
import ca.technomagniaque.agentbus.bus.CanonicalJson
import ca.technomagniaque.agentbus.crypto.CertificateChainValidator
import ca.technomagniaque.agentbus.federation.AccesPasserelle
import ca.technomagniaque.agentbus.federation.BoiteEtAntiRejeu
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
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.asn1.x509.BasicConstraints
import org.bouncycastle.asn1.x509.ExtendedKeyUsage
import org.bouncycastle.asn1.x509.Extension
import org.bouncycastle.asn1.x509.KeyPurposeId
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.Config
import java.io.File
import java.lang.reflect.Proxy
import java.math.BigInteger
import java.security.KeyPair
import java.security.SecureRandom
import java.security.Signature
import java.security.cert.X509Certificate
import java.util.Date
import java.util.Optional
import java.util.concurrent.CompletableFuture

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35])
class FileAttentePersistanteA91Test {

    @get:Rule
    val tmpDir = TemporaryFolder()

    @Before
    fun init() {
        WorkManagerTestInitHelper.initializeTestWorkManager(RuntimeEnvironment.getApplication())
    }

    @After
    fun tearDown() {
        val ctx = RuntimeEnvironment.getApplication()
        BusService.effacerOrdresIncertains(ctx)
        BusService.effacerRegistreAntiRejeu(ctx)
    }

    private fun emettreFeuille(pki: TestPki, cn: String, ou: String): Pair<KeyPair, X509Certificate> {
        val kp = TestPki.ecKeyPair()
        val now = System.currentTimeMillis()
        val b = JcaX509v3CertificateBuilder(
            X500Name.getInstance(pki.caCert.subjectX500Principal.encoded),
            BigInteger(64, SecureRandom()),
            Date(now - 60_000),
            Date(now + 86_400_000L),
            X500Name("CN=$cn, OU=$ou, O=${pki.organisation}"),
            kp.public,
        )
        b.addExtension(Extension.basicConstraints, true, BasicConstraints(false))
        b.addExtension(Extension.extendedKeyUsage, false, ExtendedKeyUsage(KeyPurposeId.id_kp_clientAuth))
        return kp to JcaX509CertificateConverter().getCertificate(b.build(JcaContentSignerBuilder("SHA256withECDSA").build(pki.caKeys.private)))
    }

    private fun fauxClient(publications: MutableList<String>): Mqtt5AsyncClient {
        val okRes = Proxy.newProxyInstance(
            Mqtt5PublishResult::class.java.classLoader,
            arrayOf(Mqtt5PublishResult::class.java),
        ) { _, m, _ -> if (m.name == "getError") Optional.empty<Throwable>() else null } as Mqtt5PublishResult
        var curPayload = ByteArray(0)
        val fakeSend = Proxy.newProxyInstance(
            Mqtt5PublishBuilder.Send.Complete::class.java.classLoader,
            arrayOf(Mqtt5PublishBuilder.Send.Complete::class.java),
        ) { proxy, m, args ->
            when (m.name) {
                "payload" -> { curPayload = (args!![0] as ByteArray).copyOf(); proxy }
                "send" -> {
                    publications += curPayload.toString(Charsets.UTF_8)
                    CompletableFuture.completedFuture(okRes)
                }
                else -> proxy
            }
        } as Mqtt5PublishBuilder.Send.Complete<*>
        return Proxy.newProxyInstance(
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
    }

    @Test
    fun a91_messagesEnAttenteSurvieAuRedemarrageEtPrisLesRetire() {
        val caApp = TestPki("CA App", "organisation-a")
        val caHl = TestPki("CA HL", "organisation-a")
        val machine = "mob-a91"
        val kpTel = emettreFeuille(caApp, "telephone-$machine", "principal")
        val zone = MaZone(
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
            inscritLe = "2026-12-30T10:00:00Z",
            confianceJson = TestPki.confianceJsonPourTest("organisation-a", "zone-a", "claude@serveur-a", "standard", caApp.caCert, caHl.caCert),
        )

        val dir = tmpDir.newFolder("a91")
        val boiteFile = File(dir, "agentbus-boite-et-rejeu.json")
        val pubs1 = mutableListOf<String>()
        val client1 = BusClient(
            ca = caApp.caCert,
            identiteMachine = machine,
            instance = "inst-a91",
            listener = {},
            candidates = { emptyList() },
            internet = { InternetAvailability.Unavailable("test") },
            zone = zone,
            signataireTls = { kpTel.second to Signature.getInstance("SHA256withECDSA").apply { initSign(kpTel.first.private) } },
            boitePersistante = BoiteEtAntiRejeu(boiteFile),
        )
        client1.attacherClientPourTest(fauxClient(pubs1))
        assertTrue(client1.send("agent@srv", "message a conserver"))
        val env = CanonicalJson.parseStrictObject(pubs1.single())
        val msgId = CanonicalJson.parseStrictObject(env["corps"] as String)["id"] as String
        assertEquals(listOf(msgId), client1.etatActuel().messagesEnAttenteIds)
        client1.disconnectAndWait(1_000L)

        // Redémarrage : un nouveau BusClient sur les mêmes fichiers doit restaurer la file d'attente.
        val pubs2 = mutableListOf<String>()
        val client2 = BusClient(
            ca = caApp.caCert,
            identiteMachine = machine,
            instance = "inst-a91",
            listener = {},
            candidates = { emptyList() },
            internet = { InternetAvailability.Unavailable("test") },
            zone = zone,
            boitePersistante = BoiteEtAntiRejeu(boiteFile),
        )
        assertEquals(
            "A91 : le message en attente doit survivre au redémarrage",
            listOf(msgId),
            client2.etatActuel().messagesEnAttenteIds,
        )
        client2.attacherClientPourTest(fauxClient(pubs2))
        assertEquals(1, client2.representerEnAttentePourTest())
        assertEquals(1, pubs2.size)

        // Réception de `pris` retire définitivement le message du disque.
        val topicDescente = "federation/v1/descente/OU=principal,CN=${zone.cnCertificat}"
        val fauxPris = Proxy.newProxyInstance(
            Mqtt5Publish::class.java.classLoader,
            arrayOf(Mqtt5Publish::class.java),
        ) { _, m, _ ->
            when (m.name) {
                "getTopic" -> MqttTopic.of(topicDescente)
                "getPayloadAsBytes" -> """{"v":1,"pris":["organisation-a/zone-a/$msgId"]}""".toByteArray(Charsets.UTF_8)
                else -> null
            }
        } as Mqtt5Publish
        client2.traiterPublicationPourTest(fauxPris, "organisation-a/passerelle-1")
        assertTrue(client2.etatActuel().messagesEnAttenteIds.isEmpty())
        client2.disconnectAndWait(1_000L)

        val client3 = BusClient(
            ca = caApp.caCert,
            identiteMachine = machine,
            instance = "inst-a91",
            listener = {},
            candidates = { emptyList() },
            internet = { InternetAvailability.Unavailable("test") },
            zone = zone,
            boitePersistante = BoiteEtAntiRejeu(boiteFile),
        )
        assertTrue(client3.etatActuel().messagesEnAttenteIds.isEmpty())
        client3.disconnectAndWait(1_000L)
    }
}
