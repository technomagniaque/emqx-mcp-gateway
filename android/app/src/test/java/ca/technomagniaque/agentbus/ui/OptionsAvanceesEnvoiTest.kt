package ca.technomagniaque.agentbus.ui

import android.widget.EditText
import androidx.work.testing.WorkManagerTestInitHelper
import ca.technomagniaque.agentbus.bus.CanonicalJson
import ca.technomagniaque.agentbus.crypto.CertificateChainValidator
import ca.technomagniaque.agentbus.federation.AccesPasserelle
import ca.technomagniaque.agentbus.federation.MaZone
import ca.technomagniaque.agentbus.federation.MaZoneStore
import ca.technomagniaque.agentbus.federation.NiveauCriticite
import ca.technomagniaque.agentbus.federation.RattachementGroupe
import ca.technomagniaque.agentbus.federation.TypeControleur
import ca.technomagniaque.agentbus.mqtt.BusClient
import ca.technomagniaque.agentbus.mqtt.InternetAvailability
import ca.technomagniaque.agentbus.tls.TestPki
import com.hivemq.client.mqtt.MqttClientState
import com.hivemq.client.mqtt.mqtt5.Mqtt5AsyncClient
import com.hivemq.client.mqtt.mqtt5.message.publish.Mqtt5PublishBuilder
import com.hivemq.client.mqtt.mqtt5.message.publish.Mqtt5PublishResult
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.Robolectric
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.Config
import java.lang.reflect.Proxy
import java.security.Signature
import java.time.Instant
import java.util.concurrent.CompletableFuture

/**
 * Vérifie l'étape 8 : saisie facultative d'une zone cible et d'un sujet sous « Options avancées »,
 * propagation dans l'enveloppe déposée, et refus d'un sujet invalide avant signature.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35])
class OptionsAvanceesEnvoiTest {

    @Before
    fun initWorkManager() {
        WorkManagerTestInitHelper.initializeTestWorkManager(RuntimeEnvironment.getApplication())
    }

    private fun creerZone(): Pair<TestPki, MaZone> {
        val caApp = TestPki("CA App", "Org A")
        val caHl = TestPki("CA HL", "Org A")
        val zone = MaZone(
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
        return caApp to zone
    }

    @Test
    fun mainActivityExposeZoneCibleEtSujetSousOptionsAvancees() {
        val (_, zone) = creerZone()
        MaZoneStore(RuntimeEnvironment.getApplication()).enregistrerNouvelleZone(zone)
        val controller = Robolectric.buildActivity(MainActivity::class.java).create()
        val activity = controller.get()
        val zoneField = runCatching { MainActivity::class.java.getDeclaredField("zoneCibleInput") }.getOrNull()
        val sujetField = runCatching { MainActivity::class.java.getDeclaredField("sujetInput") }.getOrNull()
        assertTrue("MainActivity doit exposer le champ zoneCibleInput sous Options avancées", zoneField != null)
        assertTrue("MainActivity doit exposer le champ sujetInput sous Options avancées", sujetField != null)
        controller.destroy()
    }

    @Test
    fun sujetInvalideRefuseAvantSignatureEtEnvoiPorteZoneEtSujet() {
        val (caApp, zone) = creerZone()
        val tel = caApp.client(zone.cnCertificat)
        var appelsSignataire = 0
        val payloads = mutableListOf<String>()

        val fakeResult = Proxy.newProxyInstance(
            Mqtt5PublishResult::class.java.classLoader,
            arrayOf(Mqtt5PublishResult::class.java),
        ) { _, method, _ -> if (method.name == "getError") java.util.Optional.empty<Throwable>() else null } as Mqtt5PublishResult
        var curPayload = ByteArray(0)
        val fakeSend = Proxy.newProxyInstance(
            Mqtt5PublishBuilder.Send.Complete::class.java.classLoader,
            arrayOf(Mqtt5PublishBuilder.Send.Complete::class.java),
        ) { proxy, method, args ->
            when (method.name) {
                "payload" -> { curPayload = (args!![0] as ByteArray).copyOf(); proxy }
                "send" -> { payloads += String(curPayload, Charsets.UTF_8); CompletableFuture.completedFuture(fakeResult) }
                else -> proxy
            }
        } as Mqtt5PublishBuilder.Send.Complete<*>
        val fakeClient = Proxy.newProxyInstance(
            Mqtt5AsyncClient::class.java.classLoader,
            arrayOf(Mqtt5AsyncClient::class.java),
        ) { _, method, _ ->
            when (method.name) {
                "publishWith" -> fakeSend
                "getState" -> MqttClientState.CONNECTED
                else -> null
            }
        } as Mqtt5AsyncClient

        val client = BusClient(
            ca = caApp.caCert,
            identiteMachine = zone.identiteMachine,
            instance = "inst1",
            listener = {},
            candidates = { emptyList() },
            internet = { InternetAvailability.Unavailable("test") },
            zone = zone,
            signataireTls = {
                appelsSignataire++
                tel.certificate to Signature.getInstance("SHA256withECDSA").apply { initSign(tel.keyPair.private) }
            },
        )
        client.attacherClientPourTest(fakeClient)

        // Sujet invalide : doit refuser AVANT de toucher à la clé / signature
        val okInvalide = client.send("agent@serveur-b", "bonjour", zoneCible = "zone-b", sujet = "sujet invalide !")
        assertFalse("un sujet invalide doit être refusé", okInvalide)
        assertEquals("aucune signature ne doit être demandée sur un sujet invalide", 0, appelsSignataire)
        assertTrue(payloads.isEmpty())

        // Zone cible + sujet valides : l'enveloppe déposée porte la zone et le sujet saisis, sans mélanger fil et sujet
        val okValide = client.send("agent@serveur-b", "bonjour zone b", zoneCible = "zone-b", sujet = "sujet/test-1")
        assertTrue("l'envoi vers une autre zone avec sujet valide doit réussir", okValide)
        assertEquals(1, appelsSignataire)
        assertEquals(1, payloads.size)
        val env = CanonicalJson.parseStrictObject(payloads.single())
        val corps = CanonicalJson.parseStrictObject(env["corps"] as String)
        assertEquals("zone-b", corps["zone_destination"])
        assertEquals("sujet/test-1", corps["sujet"])
    }
}
