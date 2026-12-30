package ca.technomagniaque.agentbus.federation

import android.content.Context
import android.view.View
import android.view.ViewGroup
import android.widget.TextView
import androidx.test.core.app.ApplicationProvider
import androidx.work.testing.WorkManagerTestInitHelper
import ca.technomagniaque.agentbus.bus.Address
import ca.technomagniaque.agentbus.bus.BusProtocol
import ca.technomagniaque.agentbus.bus.CanonicalJson
import ca.technomagniaque.agentbus.crypto.CertificateChainValidator
import ca.technomagniaque.agentbus.crypto.KeyAliases
import ca.technomagniaque.agentbus.mqtt.BusClient
import ca.technomagniaque.agentbus.mqtt.BusService
import ca.technomagniaque.agentbus.mqtt.BusState
import ca.technomagniaque.agentbus.mqtt.InternetAvailability
import ca.technomagniaque.agentbus.tls.TestPki
import ca.technomagniaque.agentbus.ui.MaCleOrdresActivity
import ca.technomagniaque.agentbus.ui.MainActivity
import com.hivemq.client.mqtt.MqttClientState
import com.hivemq.client.mqtt.datatypes.MqttTopic
import com.hivemq.client.mqtt.mqtt5.Mqtt5AsyncClient
import com.hivemq.client.mqtt.mqtt5.message.publish.Mqtt5Publish
import com.hivemq.client.mqtt.mqtt5.message.publish.Mqtt5PublishBuilder
import com.hivemq.client.mqtt.mqtt5.message.publish.Mqtt5PublishResult
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.Robolectric
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import java.lang.reflect.Proxy
import java.security.Signature
import java.time.Instant
import java.util.Optional
import java.util.concurrent.CompletableFuture
import java.util.concurrent.CopyOnWriteArrayList

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35])
class StatutCleOrdresA89Test {

    @Before
    fun init() {
        WorkManagerTestInitHelper.initializeTestWorkManager(ApplicationProvider.getApplicationContext())
        BusService.preparerSessionPourTest(null)
        BusService.reinitialiserEtat()
    }

    @After
    fun tearDown() {
        MaCleOrdresActivityA89Test.clePubliqueInjectee = null
        BusService.preparerSessionPourTest(null)
        BusService.reinitialiserEtat()
    }

    private class MaCleOrdresActivityA89Test : MaCleOrdresActivity() {
        override fun chargerClePubliqueOrdres(alias: String): java.security.PublicKey? = clePubliqueInjectee

        companion object {
            var clePubliqueInjectee: java.security.PublicKey? = null
        }
    }

    private fun creerZone(): Pair<MaZone, TestPki> {
        val caApp = TestPki("CA App", "organisation-a")
        val caHl = TestPki("CA HL", "organisation-a")
        val zone = MaZone(
            zoneId = "zone-a",
            nomZone = "Zone A",
            organisationId = "organisation-a",
            nomOrganisation = "Org A",
            caPem = CertificateChainValidator.toPem(listOf(caApp.caCert)),
            caSha256 = CertificateChainValidator.sha256Certificat(caApp.caCert),
            identiteMachine = "mob-a89",
            serveurInscriptionUrl = "https://join.exemple.org:8443",
            groupe = RattachementGroupe("principal", TypeControleur.PRINCIPAL, "claude@serveur-a"),
            criticite = NiveauCriticite.STANDARD,
            acces = listOf(AccesPasserelle("gw.exemple.org", 8883)),
            inscritLe = "2026-12-28T00:00:00Z",
            confianceJson = TestPki.confianceJsonPourTest(
                organisation = "organisation-a",
                zone = "zone-a",
                controleur = "claude@serveur-a",
                criticite = "standard",
                caAppareils = caApp.caCert,
                caHorsLigne = caHl.caCert,
            ),
        )
        return zone to caApp
    }

    private fun fauxClient(captures: CopyOnWriteArrayList<Pair<String, ByteArray>>): Mqtt5AsyncClient {
        var dernierTopic = ""
        var dernierPayload = ByteArray(0)
        val okRes = Proxy.newProxyInstance(
            Mqtt5PublishResult::class.java.classLoader,
            arrayOf(Mqtt5PublishResult::class.java),
        ) { _, m, _ -> if (m.name == "getError") Optional.empty<Throwable>() else null } as Mqtt5PublishResult

        val sendBuilder = Proxy.newProxyInstance(
            Mqtt5PublishBuilder.Send.Complete::class.java.classLoader,
            arrayOf(Mqtt5PublishBuilder.Send.Complete::class.java),
        ) { proxy, m, args ->
            when (m.name) {
                "topic" -> { dernierTopic = args?.firstOrNull()?.toString().orEmpty(); proxy }
                "payload" -> { dernierPayload = args?.firstOrNull() as? ByteArray ?: ByteArray(0); proxy }
                "send" -> {
                    captures += dernierTopic to dernierPayload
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
                "publishWith" -> sendBuilder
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

    private fun extraireTextes(v: View): List<String> {
        val out = mutableListOf<String>()
        if (v is TextView) out += v.text.toString()
        if (v is ViewGroup) {
            for (i in 0 until v.childCount) out += extraireTextes(v.getChildAt(i))
        }
        return out
    }

    @Test
    fun troisEtatsCleOrdresEtPrisOrdreVsPrisMessageEtRetraitLectureClesOrdres() {
        val ctx = ApplicationProvider.getApplicationContext<Context>()
        val (zone, caApp) = creerZone()
        val store = MaZoneStore(ctx)
        store.enregistrerNouvelleZone(zone)

        try {
            val kpTls = TestPki.ecKeyPair()
            val certTls = caApp.client(KeyAliases.cnTls(zone.identiteMachine)).certificate

            val captures = CopyOnWriteArrayList<Pair<String, ByteArray>>()
            val etats = CopyOnWriteArrayList<BusState>()
            val client = BusClient(
                ca = zone.caCertificate(),
                identiteMachine = zone.identiteMachine,
                instance = "inst1",
                listener = { st ->
                    etats += st
                    val gen = BusService::class.java.getDeclaredField("generationCourante").apply { isAccessible = true }
                        .get(null) as java.util.concurrent.atomic.AtomicLong
                    BusService.appliquerEtatService(gen.get(), st) {}
                },
                candidates = { emptyList() },
                internet = { InternetAvailability.Unavailable("test") },
                zone = zone,
                signataireTls = { certTls to Signature.getInstance("SHA256withECDSA").apply { initSign(kpTls.private) } },
            )
            BusService.preparerSessionPourTest(client)
            client.attacherClientPourTest(fauxClient(captures))

            // 1) État initial : « pas encore essayée » (pas « en attente » ni « acceptée »)
            val main1 = Robolectric.buildActivity(MainActivity::class.java).create().get()
            val textesInit = extraireTextes(main1.window.decorView)
            assertTrue(
                "A89 : état initial attendu « pas encore essayée » : $textesInit",
                textesInit.any { it.contains("pas encore essayée", ignoreCase = true) },
            )
            assertFalse(
                "A89 : ne doit pas afficher « en attente de l'accord » avant premier essai",
                textesInit.any { it.contains("en attente de l'accord", ignoreCase = true) },
            )
            main1.finish()

            // 2) Envoi d'un message normal + réception de son `pris` -> statut ne change PAS
            assertTrue(client.send("agent@serveur-a", "question simple"))
            val envMsg = CanonicalJson.parseStrictObject(String(captures.last().second, Charsets.UTF_8))
            val msgId = CanonicalJson.parseStrictObject(envMsg["corps"] as String)["id"] as String

            val topicDescente = "federation/v1/descente/OU=principal,CN=${zone.cnCertificat}"
            client.traiterPublicationPourTest(
                fauxPublish(topicDescente, """{"v":1,"pris":["organisation-a/zone-a/$msgId"]}"""),
                "organisation-a/passerelle-gw1",
            )
            val mainApresMsg = Robolectric.buildActivity(MainActivity::class.java).create().get()
            val textesApresMsg = extraireTextes(mainApresMsg.window.decorView)
            assertTrue(
                "A89 : le `pris` d'un message normal ne doit pas changer l'état de la clé d'ordres : $textesApresMsg",
                textesApresMsg.any { it.contains("pas encore essayée", ignoreCase = true) },
            )
            mainApresMsg.finish()

            // 3) Envoi d'un ordre puis réception de l'avis `cle_ordres_inconnue` -> passe à « en attente »
            val ordRefusId = "ord-refus-1"
            client.sendSignedOrder(
                mapOf(
                    "v" to 1,
                    "corps" to CanonicalJson.compact(
                        mapOf(
                            "v" to 1,
                            "id" to ordRefusId,
                            "nature" to "ordre",
                            "expire" to LectureStricteProtocole.ecrireDateUtc(Instant.now().plusSeconds(300)),
                        ),
                    ),
                    "chemin" to emptyList<Any>(),
                ),
            ) {}
            client.traiterPublicationPourTest(
                fauxPublish(topicDescente, """{"v":1,"avis":{"id":"$ordRefusId","code":"cle_ordres_inconnue","raison":"en attente"}}"""),
                "organisation-a/passerelle-gw1",
            )
            val mainAttente = Robolectric.buildActivity(MainActivity::class.java).create().get()
            assertTrue(
                "A89 : après cle_ordres_inconnue, doit passer à « en attente de l'accord d'un administrateur »",
                extraireTextes(mainAttente.window.decorView).any {
                    it.contains("en attente de l'accord d'un administrateur", ignoreCase = true)
                },
            )
            mainAttente.finish()

            // 4) Envoi d'un ordre + réception du `pris` pour cet ORDRE -> passe à « acceptée »
            val ordId = "ord-a89-ok-1"
            val payloadOrdre = mapOf(
                "v" to 1,
                "corps" to CanonicalJson.compact(
                    mapOf(
                        "v" to 1,
                        "id" to ordId,
                        "nature" to "ordre",
                        "expire" to LectureStricteProtocole.ecrireDateUtc(Instant.now().plusSeconds(300)),
                    ),
                ),
                "chemin" to emptyList<Any>(),
            )
            client.sendSignedOrder(payloadOrdre) {}
            client.traiterPublicationPourTest(
                fauxPublish(topicDescente, """{"v":1,"pris":["organisation-a/zone-a/$ordId"]}"""),
                "organisation-a/passerelle-gw1",
            )

            val mainAccepte = Robolectric.buildActivity(MainActivity::class.java).create().get()
            val textesAccepte = extraireTextes(mainAccepte.window.decorView)
            assertTrue(
                "A89 : après `pris` d'un ordre, doit afficher « acceptée » : $textesAccepte",
                textesAccepte.any { it.contains("Clé d'ordres : acceptée", ignoreCase = true) },
            )
            mainAccepte.finish()

            MaCleOrdresActivityA89Test.clePubliqueInjectee = kpTls.public
            val cleAct = Robolectric.buildActivity(MaCleOrdresActivityA89Test::class.java).create().get()
            assertTrue(
                "A89 : MaCleOrdresActivity doit aussi afficher « acceptée »",
                extraireTextes(cleAct.window.decorView).any { it.contains("acceptée", ignoreCase = true) },
            )
            cleAct.finish()

            // 5) Retrait de la lecture de `cles_ordres` (A94)
            var rejet: ErreurFederationProtocole? = null
            BusProtocol.parseIncoming(
                me = Address("telephone", zone.identiteMachine, "inst1"),
                topic = topicDescente,
                payload = CanonicalJson.compact(mapOf("v" to 1, "cles_ordres" to emptyList<String>())).toByteArray(),
                zone = zone,
                confiance = zone.confianceLocale(),
                onRejetEnveloppe = { rejet = it },
            )
            assertEquals("A94 : cles_ordres ne doit plus être lu sur le bus", "format_invalide", rejet?.code)
        } finally {
            store.quitterZone(true, {})
        }
    }
}
