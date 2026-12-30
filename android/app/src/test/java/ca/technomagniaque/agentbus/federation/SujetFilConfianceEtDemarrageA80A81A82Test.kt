package ca.technomagniaque.agentbus.federation

import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import androidx.test.core.app.ApplicationProvider
import ca.technomagniaque.agentbus.bus.CanonicalJson
import ca.technomagniaque.agentbus.crypto.CertificateChainValidator
import ca.technomagniaque.agentbus.mqtt.BusClient
import ca.technomagniaque.agentbus.mqtt.BusService
import ca.technomagniaque.agentbus.mqtt.DemarrageReceiver
import ca.technomagniaque.agentbus.mqtt.InternetAvailability
import ca.technomagniaque.agentbus.provisionnement.InvitationOuverte
import ca.technomagniaque.agentbus.tls.TestPki
import com.hivemq.client.mqtt.MqttClientState
import com.hivemq.client.mqtt.mqtt5.Mqtt5AsyncClient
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
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.Shadows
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
class SujetFilConfianceEtDemarrageA80A81A82Test {

    @After
    fun tearDown() {
        val ctx = ApplicationProvider.getApplicationContext<Context>()
        BusService.preparerSessionPourTest(null)
        runCatching { MaZoneStore(ctx).quitterZone(true, {}) }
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

    private fun creerZone(caApp: TestPki, caHl: TestPki): MaZone = MaZone(
        zoneId = "zone-a",
        nomZone = "Zone A",
        organisationId = "organisation-a",
        nomOrganisation = "Org A",
        caPem = CertificateChainValidator.toPem(listOf(caApp.caCert)),
        caSha256 = CertificateChainValidator.sha256Certificat(caApp.caCert),
        identiteMachine = "mob-a80",
        serveurInscriptionUrl = "https://join.exemple.org:8443",
        groupe = RattachementGroupe("principal", TypeControleur.PRINCIPAL, "claude@serveur-a"),
        criticite = NiveauCriticite.STANDARD,
        acces = listOf(AccesPasserelle("gw.exemple.org", 8883)),
        inscritLe = "2026-12-30T10:00:00Z",
        confianceJson = TestPki.confianceJsonPourTest("organisation-a", "zone-a", "claude@serveur-a", "standard", caApp.caCert, caHl.caCert),
    )

    @Test
    fun a80_sendAvecSujetLaisseFilNullEtNeMelangePasLesConversations() {
        val caApp = TestPki("CA App", "organisation-a")
        val caHl = TestPki("CA HL", "organisation-a")
        val zone = creerZone(caApp, caHl)
        val kpTel = emettreFeuille(caApp, "telephone-mob-a80", "principal")

        val publications = mutableListOf<String>()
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

        val client = BusClient(
            ca = caApp.caCert,
            identiteMachine = zone.identiteMachine,
            instance = "i-a80",
            listener = {},
            candidates = { emptyList() },
            internet = { InternetAvailability.Unavailable("test") },
            zone = zone,
            signataireTls = {
                kpTel.second to Signature.getInstance("SHA256withECDSA").apply { initSign(kpTel.first.private) }
            },
        )
        client.attacherClientPourTest(fakeClient)
        BusService.preparerSessionPourTest(client)

        assertTrue(BusService.send("agent@srv", "premier message", sujet = "supervision/alerte"))
        val env = CanonicalJson.parseStrictObject(publications.last())
        val corps = CanonicalJson.parseStrictObject(env["corps"] as String)
        assertEquals("supervision/alerte", corps["sujet"])
        assertNull("A80 : le sujet ne doit pas servir de fil de conversation", corps["fil"])
    }

    @Test
    fun a81_confianceGardeeEnUneSeuleCopieEtChampsObligatoiresDansInvitationOuverte() {
        val ctx = ApplicationProvider.getApplicationContext<Context>()
        val caApp = TestPki("CA App", "organisation-a")
        val caHl = TestPki("CA HL", "organisation-a")
        val zone = creerZone(caApp, caHl)

        MaZoneStore(ctx).enregistrerNouvelleZone(zone)
        assertFalse(
            "A81 : aucun double fichier confiance.json ne doit être écrit sur disque",
            File(ctx.filesDir, "confiance.json").exists(),
        )

        val aConstructeurDefaut = InvitationOuverte::class.java.declaredConstructors.any { ctor ->
            ctor.parameterTypes.lastOrNull()?.name?.contains("DefaultConstructorMarker") == true
        }
        assertFalse("A81 : InvitationOuverte ne doit plus avoir de valeurs par défaut", aConstructeurDefaut)
        // Un champ non-nullable Kotlin lève NullPointerException (via InvocationTargetException) si null lui est passé.
        val ctor = InvitationOuverte::class.java.declaredConstructors.single()
        val argsNuls = arrayOfNulls<Any?>(ctor.parameterCount)
        val exc = runCatching { ctor.newInstance(*argsNuls) }.exceptionOrNull()
        assertTrue(
            "A81 : les champs obligatoires non-nullables doivent rejeter null à l'exécution",
            exc is java.lang.reflect.InvocationTargetException && exc.cause is NullPointerException,
        )
    }

    @Test
    fun a82_demarrageReceiverNonExporteEtReagitAuxBroadcastsSysteme() {
        val ctx = ApplicationProvider.getApplicationContext<Context>()
        val info = ctx.packageManager.getReceiverInfo(
            ComponentName(ctx, DemarrageReceiver::class.java),
            PackageManager.GET_META_DATA,
        )
        assertFalse("A82 : DemarrageReceiver ne doit pas être exporté", info.exported)

        val caApp = TestPki("CA App", "organisation-a")
        val caHl = TestPki("CA HL", "organisation-a")
        MaZoneStore(ctx).enregistrerNouvelleZone(creerZone(caApp, caHl))
        val app = ctx as android.app.Application
        Shadows.shadowOf(app).clearStartedServices()
        DemarrageReceiver().onReceive(ctx, Intent(Intent.ACTION_BOOT_COMPLETED))
        assertEquals(
            BusService::class.java.name,
            Shadows.shadowOf(app).nextStartedService?.component?.className,
        )
    }
}
