package ca.technomagniaque.agentbus.mqtt

import android.view.View
import android.view.ViewGroup
import android.widget.Button
import android.widget.EditText
import android.widget.TextView
import androidx.work.testing.WorkManagerTestInitHelper
import ca.technomagniaque.agentbus.bus.CanonicalJson
import ca.technomagniaque.agentbus.crypto.CertificateChainValidator
import ca.technomagniaque.agentbus.federation.AccesPasserelle
import ca.technomagniaque.agentbus.federation.BoiteEtAntiRejeu
import ca.technomagniaque.agentbus.federation.LectureStricteProtocole
import ca.technomagniaque.agentbus.federation.MaZone
import ca.technomagniaque.agentbus.federation.MaZoneStore
import ca.technomagniaque.agentbus.federation.NiveauCriticite
import ca.technomagniaque.agentbus.federation.RattachementGroupe
import ca.technomagniaque.agentbus.federation.RegistreMessagesAttente
import ca.technomagniaque.agentbus.federation.RegistreOrdresIncertains
import ca.technomagniaque.agentbus.federation.RegistreOrdresSuivis
import ca.technomagniaque.agentbus.federation.TypeControleur
import ca.technomagniaque.agentbus.tls.TestPki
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
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.Robolectric
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.Shadows
import org.robolectric.annotation.Config
import org.robolectric.shadows.ShadowAlertDialog
import java.io.File
import java.lang.reflect.Proxy
import java.time.Instant
import java.time.temporal.ChronoUnit
import java.util.Optional
import java.util.concurrent.CompletableFuture
import java.util.concurrent.atomic.AtomicInteger

/**
 * A129 :
 * - tout ordre en file d'attente (PUBACK reçu, sans avis ni `pris`) bloque la signature,
 *   même après redémarrage, avec le bouton d'abandon ; `pris` libère aussitôt ;
 * - texte sans avis : « Ordre envoyé, pas encore confirmé par la passerelle » ;
 * - texte à l'abandon : « il peut encore arriver s'il est déjà parti » ;
 * - un avis passager tardif reçu sur un ordre déjà abandonné ne dit plus qu'il repartira.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35])
class OrdreSansReponseA129Test {

    @Before
    fun init() {
        WorkManagerTestInitHelper.initializeTestWorkManager(RuntimeEnvironment.getApplication())
        BusService.preparerSessionPourTest(null)
        ShadowAlertDialog.reset()
    }

    @After
    fun tearDown() {
        val ctx = RuntimeEnvironment.getApplication()
        BusService.preparerSessionPourTest(null)
        ShadowAlertDialog.reset()
        BusService.effacerOrdresIncertains(ctx)
        BusService.effacerMessagesEnAttente(ctx)
        BusService.effacerRegistreAntiRejeu(ctx)
        runCatching { MaZoneStore(ctx).quitterZone(true, {}) }
    }

    private fun creerZone(caApp: TestPki, caHl: TestPki, machine: String): MaZone = MaZone(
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
        acces = listOf(AccesPasserelle("127.0.0.1", 8883)),
        inscritLe = "2026-12-30T10:00:00Z",
        confianceJson = TestPki.confianceJsonPourTest("organisation-a", "zone-a", "claude@serveur-a", "standard", caApp.caCert, caHl.caCert),
    )

    private fun fauxClientPuback(compteurPublish: AtomicInteger): Mqtt5AsyncClient {
        val okRes = Proxy.newProxyInstance(
            Mqtt5PublishResult::class.java.classLoader,
            arrayOf(Mqtt5PublishResult::class.java),
        ) { _, m, _ -> if (m.name == "getError") Optional.empty<Throwable>() else null } as Mqtt5PublishResult
        val fakeSend = Proxy.newProxyInstance(
            Mqtt5PublishBuilder.Send.Complete::class.java.classLoader,
            arrayOf(Mqtt5PublishBuilder.Send.Complete::class.java),
        ) { proxy, m, _ ->
            if (m.name == "send") {
                compteurPublish.incrementAndGet()
                CompletableFuture.completedFuture(okRes)
            } else {
                proxy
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

    private fun payloadOrdre(id: String, expire: Instant): Map<String, Any?> = linkedMapOf(
        "v" to 1,
        "corps" to CanonicalJson.compact(
            linkedMapOf(
                "id" to id,
                "expire" to LectureStricteProtocole.ecrireDateUtc(expire),
            ),
        ),
        "signature" to linkedMapOf("cert_pem" to "s", "sig" to "s"),
        "chemin" to emptyList<Any>(),
    )

    private fun trouverBouton(root: View, texteContenu: String): Button? {
        if (root is Button && root.text.toString().contains(texteContenu, ignoreCase = true)) return root
        if (root is ViewGroup) {
            for (i in 0 until root.childCount) {
                trouverBouton(root.getChildAt(i), texteContenu)?.let { return it }
            }
        }
        return null
    }

    private fun creerClient(caApp: TestPki, zone: MaZone, filesDir: File): BusClient = BusClient(
        ca = caApp.caCert,
        identiteMachine = zone.identiteMachine,
        instance = "inst-a129",
        listener = { st -> BusService.appliquerEtatService(st) {} },
        candidates = { emptyList() },
        internet = { InternetAvailability.Unavailable("test") },
        zone = zone,
        boitePersistante = BoiteEtAntiRejeu(File(filesDir, "agentbus-boite-et-rejeu.json")),
        registreOrdresIncertains = RegistreOrdresIncertains(File(filesDir, "agentbus-ordres-incertains.json")),
        registreOrdresSuivis = RegistreOrdresSuivis(File(filesDir, "agentbus-ordres-suivis.json")),
        registreMessagesAttente = RegistreMessagesAttente(File(filesDir, "agentbus-messages-attente.json")),
    )

    @Test
    fun pubackSansAvisNiPris_bloqueSignatureMemeApresRedemarrageEtPrisLibere() {
        val ctx = RuntimeEnvironment.getApplication()
        val caApp = TestPki("CA App", "organisation-a")
        val caHl = TestPki("CA HL", "organisation-a")
        val zone = creerZone(caApp, caHl, "mob-a129-ok")
        MaZoneStore(ctx).enregistrerNouvelleZone(zone)

        val publications = AtomicInteger(0)
        val client1 = creerClient(caApp, zone, ctx.filesDir)
        client1.attacherClientPourTest(fauxClientPuback(publications))
        BusService.preparerSessionPourTest(client1)

        val expire = Instant.now().truncatedTo(ChronoUnit.SECONDS).plusSeconds(600)
        val idOrdre = "ord-a129-sans-avis-1"
        client1.sendSignedOrder(payloadOrdre(idOrdre, expire)) {}

        // 1) PUBACK reçu, aucun avis ni pris : signature déjà bloquée.
        assertTrue("A129 : un ordre en file sans avis doit bloquer la signature", client1.aOrdreEnIncertitude())
        client1.disconnectAndWait(1_000L)

        // 2) Redémarrage : reste bloqué et affiche le texte sans avis + bouton d'abandon.
        val client2 = creerClient(caApp, zone, ctx.filesDir)
        client2.attacherClientPourTest(fauxClientPuback(publications))
        BusService.preparerSessionPourTest(client2)
        BusService.appliquerEtatService(client2.etatActuel()) {}

        val controller = Robolectric.buildActivity(MainActivity::class.java).create().start().resume()
        val activity = controller.get()
        try {
            Shadows.shadowOf(android.os.Looper.getMainLooper()).idle()
            val orderStatus = MainActivity::class.java.getDeclaredField("orderStatus").apply { isAccessible = true }.get(activity) as TextView
            val orderText = MainActivity::class.java.getDeclaredField("orderText").apply { isAccessible = true }.get(activity) as EditText
            orderText.setText("autre ordre")

            assertTrue("A129 : après redémarrage, la signature doit rester bloquée", client2.aOrdreEnIncertitude())
            assertTrue(
                "A129 : texte sans avis attendu, reçu : '${orderStatus.text}'",
                orderStatus.text.toString().contains("Ordre envoyé, pas encore confirmé par la passerelle"),
            )
            val btnAbandonner = trouverBouton(activity.window.decorView, "Abandonner cet ordre")!!
            assertEquals(View.VISIBLE, btnAbandonner.visibility)

            val btnSigner = trouverBouton(activity.window.decorView, "Signer (empreinte)")!!
            btnSigner.performClick()
            assertNull("A129 : bloqué tant que l'ordre attend", ShadowAlertDialog.getLatestAlertDialog())

            // 3) Réception de `pris` : libère aussitôt.
            val topicDescente = "federation/v1/descente/OU=principal,CN=${zone.cnCertificat}"
            client2.traiterPublicationPourTest(
                fauxPublish(topicDescente, """{"v":1,"pris":["organisation-a/zone-a/$idOrdre"]}"""),
                "organisation-a/passerelle-1",
            )
            Shadows.shadowOf(android.os.Looper.getMainLooper()).idle()

            assertFalse("A129 : pris doit libérer la signature aussitôt", client2.aOrdreEnIncertitude())
            assertEquals(View.GONE, btnAbandonner.visibility)
            btnSigner.performClick()
            val dlg = ShadowAlertDialog.getLatestAlertDialog()
            assertNotNull("A129 : après pris, la signature doit redevenir possible", dlg)
            dlg?.dismiss()
        } finally {
            controller.destroy()
            client2.disconnectAndWait(1_000L)
        }
    }

    @Test
    fun abandonPuisAvisPassagerTardif_texteJusteEtNeDitPlusQuIlRepartira() {
        val ctx = RuntimeEnvironment.getApplication()
        val caApp = TestPki("CA App", "organisation-a")
        val caHl = TestPki("CA HL", "organisation-a")
        val zone = creerZone(caApp, caHl, "mob-a129-ab")
        MaZoneStore(ctx).enregistrerNouvelleZone(zone)

        val publications = AtomicInteger(0)
        val client = creerClient(caApp, zone, ctx.filesDir)
        client.attacherClientPourTest(fauxClientPuback(publications))
        BusService.preparerSessionPourTest(client)

        val expire = Instant.now().truncatedTo(ChronoUnit.SECONDS).plusSeconds(600)
        val idOrdre = "ord-a129-abandon-tardif-1"
        client.sendSignedOrder(payloadOrdre(idOrdre, expire)) {}

        val controller = Robolectric.buildActivity(MainActivity::class.java).create().start().resume()
        val activity = controller.get()
        try {
            Shadows.shadowOf(android.os.Looper.getMainLooper()).idle()
            val orderStatus = MainActivity::class.java.getDeclaredField("orderStatus").apply { isAccessible = true }.get(activity) as TextView
            val btnAbandonner = trouverBouton(activity.window.decorView, "Abandonner cet ordre")!!
            assertEquals(View.VISIBLE, btnAbandonner.visibility)

            btnAbandonner.performClick()
            Shadows.shadowOf(android.os.Looper.getMainLooper()).idle()

            assertTrue(
                "A129 : le texte d'abandon doit prévenir qu'il peut encore arriver, reçu : '${orderStatus.text}'",
                orderStatus.text.toString().contains("il peut encore arriver s'il est déjà parti", ignoreCase = true),
            )
            assertFalse(client.aOrdreEnIncertitude())
            assertEquals(0, client.representerEnAttentePourTest())

            // Avis passager tardif reçu après abandon : ne doit NI rebloquer, NI dire qu'il repartira / reste en attente.
            val topicDescente = "federation/v1/descente/OU=principal,CN=${zone.cnCertificat}"
            client.traiterPublicationPourTest(
                fauxPublish(topicDescente, """{"v":1,"avis":{"id":"$idOrdre","code":"cle_ordres_inconnue","raison":"accord manquant"}}"""),
                "organisation-a/passerelle-1",
            )
            Shadows.shadowOf(android.os.Looper.getMainLooper()).idle()

            assertFalse("A129 : un avis tardif sur un ordre abandonné ne rebloque pas", client.aOrdreEnIncertitude())
            assertEquals(View.GONE, btnAbandonner.visibility)
            val texteApresAvis = orderStatus.text.toString()
            assertFalse("A129 : ne doit plus dire qu'il repartira : '$texteApresAvis'", texteApresAvis.contains("repartira", ignoreCase = true))
            assertFalse("A129 : ne doit plus dire qu'il reste en attente : '$texteApresAvis'", texteApresAvis.contains("reste en attente", ignoreCase = true))
            assertTrue("A129 : doit rappeler que l'ordre était déjà abandonné : '$texteApresAvis'", texteApresAvis.contains("abandonné", ignoreCase = true))
        } finally {
            controller.destroy()
            client.disconnectAndWait(1_000L)
        }
    }
}
