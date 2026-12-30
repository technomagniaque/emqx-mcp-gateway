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
import java.math.BigInteger
import java.security.SecureRandom
import java.security.Signature
import java.time.Instant
import java.time.ZoneId
import java.time.format.DateTimeFormatter
import java.time.temporal.ChronoUnit
import java.util.Date
import java.util.Optional
import java.util.concurrent.CompletableFuture
import java.util.concurrent.atomic.AtomicInteger

/**
 * A115 : après un avis passager sur un ordre (`cle_ordres_inconnue`, `service_en_reprise`, etc.),
 * l'ordre reste en attente, la signature d'un nouvel ordre reste bloquée, l'écran explique
 * jusqu'à quelle heure l'ordre repartira tout seul, et l'utilisateur peut soit l'abandonner
 * (aucun nouvel envoi, sans prétendre annuler ce qui est déjà pris), soit attendre `pris`.
 * Le même comportement tient après redémarrage.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35])
class OrdreEnAttenteA115Test {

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
        instance = "inst-a115",
        listener = { st -> BusService.appliquerEtatService(st) {} },
        candidates = { emptyList() },
        internet = { InternetAvailability.Unavailable("test") },
        zone = zone,
        boitePersistante = BoiteEtAntiRejeu(File(filesDir, "agentbus-boite-et-rejeu.json")),
        registreOrdresIncertains = RegistreOrdresIncertains(File(filesDir, "agentbus-ordres-incertains.json")),
        registreOrdresSuivis = RegistreOrdresSuivis(File(filesDir, "agentbus-ordres-suivis.json")),
        registreMessagesAttente = RegistreMessagesAttente(File(filesDir, "agentbus-messages-attente.json")),
    )

    private fun messageAttendu(expire: Instant): String {
        val hhmm = DateTimeFormatter.ofPattern("HH:mm").withZone(ZoneId.systemDefault()).format(expire)
        return "Ordre en attente : il repartira tout seul jusqu'à $hhmm, ne le signez pas de nouveau"
    }

    @Test
    fun avisPassagerCleOrdresInconnue_bloqueSignatureEtAbandonLibereSansReenvoi() {
        val ctx = RuntimeEnvironment.getApplication()
        val caApp = TestPki("CA App", "organisation-a")
        val caHl = TestPki("CA HL", "organisation-a")
        val zone = creerZone(caApp, caHl, "mob-a115-ab")
        MaZoneStore(ctx).enregistrerNouvelleZone(zone)

        val publications = AtomicInteger(0)
        val client1 = creerClient(caApp, zone, ctx.filesDir)
        client1.attacherClientPourTest(fauxClientPuback(publications))
        BusService.preparerSessionPourTest(client1)

        val expire = Instant.now().truncatedTo(ChronoUnit.SECONDS).plusSeconds(600)
        val idOrdre = "ord-a115-abandon-1"
        var errEnvoi: String? = "non-appele"
        client1.sendSignedOrder(payloadOrdre(idOrdre, expire)) { errEnvoi = it }
        assertNull("PUBACK attendu", errEnvoi)
        assertEquals(1, publications.get())

        val topicDescente = "federation/v1/descente/OU=principal,CN=${zone.cnCertificat}"
        client1.traiterPublicationPourTest(
            fauxPublish(topicDescente, """{"v":1,"avis":{"id":"$idOrdre","code":"cle_ordres_inconnue","raison":"accord manquant"}}"""),
            "organisation-a/passerelle-1",
        )

        val controller = Robolectric.buildActivity(MainActivity::class.java).create().start().resume()
        val activity = controller.get()
        try {
            Shadows.shadowOf(android.os.Looper.getMainLooper()).idle()
            val orderStatus = MainActivity::class.java.getDeclaredField("orderStatus").apply { isAccessible = true }.get(activity) as TextView
            val orderText = MainActivity::class.java.getDeclaredField("orderText").apply { isAccessible = true }.get(activity) as EditText
            orderText.setText("deuxieme ordre")

            assertTrue("A115 : après cle_ordres_inconnue, la signature doit rester bloquée", client1.aOrdreEnIncertitude())
            assertTrue(
                "A115 : l'écran doit afficher le message d'attente avec HH:MM (${messageAttendu(expire)}), reçu : '${orderStatus.text}'",
                orderStatus.text.toString().contains(messageAttendu(expire)),
            )

            val btnSigner = trouverBouton(activity.window.decorView, "Signer (empreinte)")!!
            btnSigner.performClick()
            assertNull("A115 : le bouton Signer ne doit ouvrir aucun dialogue tant que l'ordre attend", ShadowAlertDialog.getLatestAlertDialog())

            val btnAbandonner = trouverBouton(activity.window.decorView, "Abandonner cet ordre")
            assertNotNull("A115 : bouton 'Abandonner cet ordre' attendu", btnAbandonner)
            assertEquals(View.VISIBLE, btnAbandonner!!.visibility)

            btnAbandonner.performClick()
            Shadows.shadowOf(android.os.Looper.getMainLooper()).idle()

            assertFalse("A115 : après abandon, la signature doit être débloquée", client1.aOrdreEnIncertitude())
            assertTrue("A115 : l'ordre abandonné doit quitter la file d'attente", client1.etatActuel().messagesEnAttenteIds.isEmpty())
            assertEquals(0, client1.representerEnAttentePourTest())
            assertEquals("A115 : aucun nouveau PUBLISH après abandon", 1, publications.get())
            assertEquals(View.GONE, btnAbandonner.visibility)
            assertFalse(
                "A115 : l'abandon ne doit pas prétendre annuler ce qui est déjà pris : '${orderStatus.text}'",
                orderStatus.text.toString().contains("annulé sur la passerelle", ignoreCase = true),
            )
            assertTrue(
                "A115 : l'abandon doit rappeler qu'il n'annule pas un envoi déjà pris : '${orderStatus.text}'",
                orderStatus.text.toString().contains("n'annule pas", ignoreCase = true),
            )

            btnSigner.performClick()
            val dlg = ShadowAlertDialog.getLatestAlertDialog()
            assertNotNull("A115 : après abandon, signer un nouvel ordre doit redevenir possible", dlg)
            dlg?.dismiss()
        } finally {
            controller.destroy()
            client1.disconnectAndWait(1_000L)
        }

        // Après redémarrage, l'ordre abandonné ne revient pas.
        val client2 = creerClient(caApp, zone, ctx.filesDir)
        assertFalse(client2.aOrdreEnIncertitude())
        assertTrue(client2.etatActuel().messagesEnAttenteIds.isEmpty())
        client2.disconnectAndWait(1_000L)
    }

    @Test
    fun avisPassagerPuisRedemarrage_resteBloqueEtPrisOuAbandonLibere() {
        val ctx = RuntimeEnvironment.getApplication()
        val caApp = TestPki("CA App", "organisation-a")
        val caHl = TestPki("CA HL", "organisation-a")
        val zone = creerZone(caApp, caHl, "mob-a115-rd")
        MaZoneStore(ctx).enregistrerNouvelleZone(zone)

        val publications = AtomicInteger(0)
        val client1 = creerClient(caApp, zone, ctx.filesDir)
        client1.attacherClientPourTest(fauxClientPuback(publications))
        BusService.preparerSessionPourTest(client1)

        val expire = Instant.now().truncatedTo(ChronoUnit.SECONDS).plusSeconds(600)
        val idOrdre = "ord-a115-pris-1"
        client1.sendSignedOrder(payloadOrdre(idOrdre, expire)) {}
        val topicDescente = "federation/v1/descente/OU=principal,CN=${zone.cnCertificat}"
        client1.traiterPublicationPourTest(
            fauxPublish(topicDescente, """{"v":1,"avis":{"id":"$idOrdre","code":"cle_ordres_inconnue","raison":"accord manquant"}}"""),
            "organisation-a/passerelle-1",
        )
        client1.disconnectAndWait(1_000L)

        // Redémarrage avant pris / abandon : l'ordre est toujours en attente et bloque la signature.
        val pub2 = AtomicInteger(0)
        val client2 = creerClient(caApp, zone, ctx.filesDir)
        client2.attacherClientPourTest(fauxClientPuback(pub2))
        BusService.preparerSessionPourTest(client2)
        BusService.appliquerEtatService(client2.etatActuel()) {}

        val controller = Robolectric.buildActivity(MainActivity::class.java).create().start().resume()
        val activity = controller.get()
        try {
            Shadows.shadowOf(android.os.Looper.getMainLooper()).idle()
            val orderStatus = MainActivity::class.java.getDeclaredField("orderStatus").apply { isAccessible = true }.get(activity) as TextView
            val orderText = MainActivity::class.java.getDeclaredField("orderText").apply { isAccessible = true }.get(activity) as EditText
            orderText.setText("nouvel ordre")

            assertTrue("A115 : après redémarrage, la signature doit rester bloquée", client2.aOrdreEnIncertitude())
            assertTrue(
                "A115 : après redémarrage, le message d'attente doit s'afficher (${messageAttendu(expire)}), reçu : '${orderStatus.text}'",
                orderStatus.text.toString().contains(messageAttendu(expire)),
            )
            val btnAbandonner = trouverBouton(activity.window.decorView, "Abandonner cet ordre")
            assertNotNull(btnAbandonner)
            assertEquals(View.VISIBLE, btnAbandonner!!.visibility)

            val btnSigner = trouverBouton(activity.window.decorView, "Signer (empreinte)")!!
            btnSigner.performClick()
            assertNull("A115 : bloqué après redémarrage", ShadowAlertDialog.getLatestAlertDialog())

            // Sans abandon, la réception de `pris` libère la signature et retire le bouton.
            client2.traiterPublicationPourTest(
                fauxPublish(topicDescente, """{"v":1,"pris":["organisation-a/zone-a/$idOrdre"]}"""),
                "organisation-a/passerelle-1",
            )
            Shadows.shadowOf(android.os.Looper.getMainLooper()).idle()

            assertFalse("A115 : pris doit lever le blocage", client2.aOrdreEnIncertitude())
            assertTrue("A115 : pris doit vider la file", client2.etatActuel().messagesEnAttenteIds.isEmpty())
            assertEquals(View.GONE, btnAbandonner.visibility)

            btnSigner.performClick()
            val dlg = ShadowAlertDialog.getLatestAlertDialog()
            assertNotNull("A115 : après pris, la signature doit redevenir possible", dlg)
            dlg?.dismiss()
        } finally {
            controller.destroy()
            client2.disconnectAndWait(1_000L)
        }
    }

    @Test
    fun avisPassagerServiceEnRepriseSurOrdreBloque_etMessageDonneeNeBloquePasOrdre() {
        val ctx = RuntimeEnvironment.getApplication()
        val caApp = TestPki("CA App", "organisation-a")
        val caHl = TestPki("CA HL", "organisation-a")
        val zone = creerZone(caApp, caHl, "mob-a115-div")
        val kpTel = TestPki.ecKeyPair()
        val nowMs = System.currentTimeMillis()
        val certTel = JcaX509CertificateConverter().getCertificate(
            JcaX509v3CertificateBuilder(
                X500Name.getInstance(caApp.caCert.subjectX500Principal.encoded),
                BigInteger(64, SecureRandom()),
                Date(nowMs - 60_000),
                Date(nowMs + 86_400_000L),
                X500Name("CN=${zone.cnCertificat}, OU=principal"),
                kpTel.public,
            ).apply {
                addExtension(Extension.basicConstraints, true, BasicConstraints(false))
                addExtension(Extension.extendedKeyUsage, false, ExtendedKeyUsage(KeyPurposeId.id_kp_clientAuth))
            }.build(JcaContentSignerBuilder("SHA256withECDSA").build(caApp.caKeys.private)),
        )

        val publications = AtomicInteger(0)
        val client = BusClient(
            ca = caApp.caCert,
            identiteMachine = zone.identiteMachine,
            instance = "inst-a115-div",
            listener = {},
            candidates = { emptyList() },
            internet = { InternetAvailability.Unavailable("test") },
            zone = zone,
            signataireTls = {
                certTel to Signature.getInstance("SHA256withECDSA").apply { initSign(kpTel.private) }
            },
            registreOrdresIncertains = RegistreOrdresIncertains(File(ctx.filesDir, "agentbus-ordres-incertains.json")),
            registreOrdresSuivis = RegistreOrdresSuivis(File(ctx.filesDir, "agentbus-ordres-suivis.json")),
            registreMessagesAttente = RegistreMessagesAttente(File(ctx.filesDir, "agentbus-messages-attente.json")),
        )
        client.attacherClientPourTest(fauxClientPuback(publications))
        val topicDescente = "federation/v1/descente/OU=principal,CN=${zone.cnCertificat}"

        // Un message normal (donnee) qui reçoit un avis passager NE doit PAS bloquer la signature d'un ordre.
        assertTrue(client.send("agent@srv", "simple question"))
        val msgDonneeId = client.etatActuel().messagesEnAttenteIds.single()
        client.traiterPublicationPourTest(
            fauxPublish(topicDescente, """{"v":1,"avis":{"id":"$msgDonneeId","code":"service_en_reprise","raison":"reprise"}}"""),
            "organisation-a/passerelle-1",
        )
        assertFalse("A115 : un avis passager sur un message simple ne bloque pas la signature d'ordre", client.aOrdreEnIncertitude())

        // En revanche, un ordre qui reçoit `service_en_reprise` DOIT rester bloqué.
        val expire = Instant.now().truncatedTo(ChronoUnit.SECONDS).plusSeconds(600)
        val idOrdre = "ord-a115-reprise-1"
        client.sendSignedOrder(payloadOrdre(idOrdre, expire)) {}
        client.traiterPublicationPourTest(
            fauxPublish(topicDescente, """{"v":1,"avis":{"id":"$idOrdre","code":"service_en_reprise","raison":"reprise"}}"""),
            "organisation-a/passerelle-1",
        )
        assertTrue("A115 : tout avis passager sur un ordre doit bloquer la signature", client.aOrdreEnIncertitude())
        client.disconnectAndWait(1_000L)
    }
}
