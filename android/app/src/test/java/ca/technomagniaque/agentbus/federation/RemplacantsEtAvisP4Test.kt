package ca.technomagniaque.agentbus.federation

import android.widget.EditText
import androidx.work.testing.WorkManagerTestInitHelper
import ca.technomagniaque.agentbus.bus.Address
import ca.technomagniaque.agentbus.bus.BusProtocol
import ca.technomagniaque.agentbus.bus.CanonicalJson
import ca.technomagniaque.agentbus.bus.OrdreSigne
import ca.technomagniaque.agentbus.crypto.CertificateChainValidator
import ca.technomagniaque.agentbus.mqtt.BusClient
import ca.technomagniaque.agentbus.mqtt.BusService
import ca.technomagniaque.agentbus.mqtt.InternetAvailability
import ca.technomagniaque.agentbus.tls.TestPki
import ca.technomagniaque.agentbus.ui.MainActivity
import com.hivemq.client.mqtt.datatypes.MqttTopic
import com.hivemq.client.mqtt.mqtt5.message.publish.Mqtt5Publish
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
import java.lang.reflect.Proxy
import java.math.BigInteger
import java.security.KeyPair
import java.security.SecureRandom
import java.security.Signature
import java.security.cert.X509Certificate
import java.time.Duration
import java.time.Instant
import java.time.temporal.ChronoUnit
import java.util.Base64
import java.util.Date

/**
 * P4 (A57, A63) :
 * - A63 : un message du contrôleur remplacé `serveur-a.r2` est accepté ; `OrdreSigne` accepte
 *   `serveur-a.r2` ; `identifiant_perime` propose le nouveau nom avec l'accord de l'utilisateur ;
 * - A57 : `avis.id` nul est accepté par l'analyseur d'avis et `BusProtocol` ; `non_lu` affiche
 *   « lecture non confirmée » sans jamais dire « refus ».
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35])
class RemplacantsEtAvisP4Test {

    @Before
    fun init() {
        WorkManagerTestInitHelper.initializeTestWorkManager(RuntimeEnvironment.getApplication())
        BusService.preparerSessionPourTest(null)
    }

    @After
    fun tearDown() {
        BusService.preparerSessionPourTest(null)
    }

    private fun emettreFeuille(pki: TestPki, cn: String, ou: String? = null): Pair<KeyPair, X509Certificate> {
        val kp = TestPki.ecKeyPair()
        val now = System.currentTimeMillis()
        val sujet = if (ou != null) X500Name("CN=$cn, OU=$ou") else X500Name("CN=$cn")
        val builder = JcaX509v3CertificateBuilder(
            X500Name.getInstance(pki.caCert.subjectX500Principal.encoded),
            BigInteger(64, SecureRandom()),
            Date(now - 60_000),
            Date(now + 86_400_000L),
            sujet,
            kp.public,
        )
        builder.addExtension(Extension.basicConstraints, true, BasicConstraints(false))
        builder.addExtension(Extension.extendedKeyUsage, false, ExtendedKeyUsage(KeyPurposeId.id_kp_clientAuth))
        val signer = JcaContentSignerBuilder("SHA256withECDSA").build(pki.caKeys.private)
        return kp to JcaX509CertificateConverter().getCertificate(builder.build(signer))
    }

    @Test
    fun avisIdNulAccepteEtNonLuSansMotRefus() {
        // 1) A57 : non_lu = « lecture non confirmée », jamais « refus »
        val avisNonLu = AvisRefusPasserelle("msg-nl-1", "non_lu", "")
        val texteNonLu = avisNonLu.messageLisible()
        assertTrue(
            "A57 : non_lu doit mentionner 'lecture non confirmée' : $texteNonLu",
            texteNonLu.contains("lecture non confirmée", ignoreCase = true),
        )
        assertFalse(
            "A57 : non_lu ne doit jamais dire 'refus' : $texteNonLu",
            texteNonLu.contains("refus", ignoreCase = true),
        )

        val avisRejeu = AvisRefusPasserelle("msg-rej-1", "rejeu", "deja vu")
        assertFalse(
            "A57 : rejeu ne doit pas dire 'refus' : ${avisRejeu.messageLisible()}",
            avisRejeu.messageLisible().contains("refus", ignoreCase = true),
        )

        // 2) A57 : avis.id = null admis (§ 4)
        val brutNul = """{"v":1,"avis":{"id":null,"code":"format_invalide","raison":"texte illisible"}}"""
        val parse = AvisRefusPasserelle.analyserOuNull(brutNul)
        assertNotNull("A57 : un avis avec id nul doit être analysé (§ 4)", parse)
        assertEquals("format_invalide", parse!!.code)

        val caApp = TestPki("CA App", "organisation-a")
        val caHl = TestPki("CA HL", "organisation-a")
        val zone = MaZone(
            zoneId = "zone-a",
            nomZone = "Zone A",
            organisationId = "organisation-a",
            nomOrganisation = "Org A",
            caPem = CertificateChainValidator.toPem(listOf(caApp.caCert)),
            caSha256 = CertificateChainValidator.sha256Certificat(caApp.caCert),
            identiteMachine = "mob-p4",
            serveurInscriptionUrl = "https://join.exemple.org:8443",
            groupe = RattachementGroupe("principal", TypeControleur.PRINCIPAL, "claude@serveur-a"),
            criticite = NiveauCriticite.STANDARD,
            acces = listOf(AccesPasserelle("gw.exemple.org", 8883)),
            inscritLe = Instant.now().toString(),
            confianceJson = TestPki.confianceJsonPourTest("organisation-a", "zone-a", "claude@serveur-a", "standard", caApp.caCert, caHl.caCert),
        )
        val msg = BusProtocol.parseIncoming(
            me = Address("agent", "mob-p4", "inst1"),
            topic = "federation/v1/descente/OU=principal,CN=telephone-mob-p4",
            payload = brutNul.toByteArray(Charsets.UTF_8),
            zone = zone,
            confiance = zone.confianceLocale(),
            estMessageEnvoyeRecemment = { false },
        )
        assertNotNull("A57 : BusProtocol doit livrer un avis à id nul dans une zone", msg)
        assertEquals("format_invalide", msg!!.avisRefus?.code)
    }

    @Test
    fun messageDuControleurRemplaceServeurAr2AccepteEtOrdreAutoriseEtPropositionAvecAccord() {
        val now = Instant.now().truncatedTo(ChronoUnit.SECONDS)
        val caApp = TestPki("CA App", "organisation-a")
        val caHl = TestPki("CA HL", "organisation-a")
        val zone = MaZone(
            zoneId = "zone-a",
            nomZone = "Zone A",
            organisationId = "organisation-a",
            nomOrganisation = "Org A",
            caPem = CertificateChainValidator.toPem(listOf(caApp.caCert)),
            caSha256 = CertificateChainValidator.sha256Certificat(caApp.caCert),
            identiteMachine = "mob-p4",
            serveurInscriptionUrl = "https://join.exemple.org:8443",
            groupe = RattachementGroupe("principal", TypeControleur.PRINCIPAL, "claude@serveur-a"),
            criticite = NiveauCriticite.STANDARD,
            acces = listOf(AccesPasserelle("gw.exemple.org", 8883)),
            inscritLe = now.toString(),
            confianceJson = TestPki.confianceJsonPourTest("organisation-a", "zone-a", "claude@serveur-a", "standard", caApp.caCert, caHl.caCert),
        )

        // 1) A63 : Enveloppe signée par le contrôleur de la zone avec `de = claude@serveur-a.r2`
        val ctrl = emettreFeuille(caHl, "controleur-zone-a")
        val connecteur = emettreFeuille(caHl, "connecteur-zone-a")
        val passerelle = emettreFeuille(caHl, "passerelle-1")
        val corps = CanonicalJson.compact(
            linkedMapOf(
                "v" to 1,
                "id" to "msg-ctrl-r2",
                "zone_origine" to "zone-a",
                "organisation" to "organisation-a",
                "zone_destination" to "zone-a",
                "nature" to "donnee",
                "sujet" to "info",
                "de" to "claude@serveur-a.r2",
                "vers" to "agent@mob-p4",
                "texte" to "nouveau controleur en place",
                "fil" to "msg-ctrl-r2",
                "reponse_a" to null,
                "donnees" to null,
                "emis" to LectureStricteProtocole.ecrireDateUtc(now),
                "expire" to LectureStricteProtocole.ecrireDateUtc(now.plus(Duration.ofMinutes(5))),
            )
        )
        val sigOrig = Signature.getInstance("SHA256withECDSA").run {
            initSign(ctrl.first.private)
            update(EnveloppeMessage.octetsMessage(corps))
            sign()
        }
        val saut1 = CanonicalJson.compact(
            linkedMapOf(
                "passerelle" to "connecteur-zone-a",
                "organisation" to "organisation-a",
                "suivant" to "organisation-a/passerelle-1",
                "horodatage" to LectureStricteProtocole.ecrireDateUtc(now),
            )
        )
        val sigSaut1 = Signature.getInstance("SHA256withECDSA").run {
            initSign(connecteur.first.private)
            update(EnveloppeMessage.octetsSaut(corps, sigOrig, saut1))
            sign()
        }
        val saut2 = CanonicalJson.compact(
            linkedMapOf(
                "passerelle" to "passerelle-1",
                "organisation" to "organisation-a",
                "suivant" to "organisation-a/telephone-mob-p4",
                "horodatage" to LectureStricteProtocole.ecrireDateUtc(now),
            )
        )
        val sigSaut2 = Signature.getInstance("SHA256withECDSA").run {
            initSign(passerelle.first.private)
            update(EnveloppeMessage.octetsSaut(corps, sigSaut1, saut2))
            sign()
        }
        val env = CanonicalJson.compact(
            linkedMapOf(
                "v" to 1,
                "corps" to corps,
                "signature" to linkedMapOf(
                    "cert_pem" to CertificateChainValidator.toPem(listOf(ctrl.second)),
                    "sig" to Base64.getEncoder().encodeToString(sigOrig),
                ),
                "chemin" to listOf(
                    linkedMapOf(
                        "saut" to saut1,
                        "cert_pem" to CertificateChainValidator.toPem(listOf(connecteur.second)),
                        "sig" to Base64.getEncoder().encodeToString(sigSaut1),
                    ),
                    linkedMapOf(
                        "saut" to saut2,
                        "cert_pem" to CertificateChainValidator.toPem(listOf(passerelle.second)),
                        "sig" to Base64.getEncoder().encodeToString(sigSaut2),
                    ),
                ),
            )
        )

        val verif = EnveloppeMessage.verifierReceptionTelephone(
            brut = env,
            confiance = zone.confianceLocale(),
            moi = "organisation-a/telephone-mob-p4",
            zone = "zone-a",
            deposant = "organisation-a/passerelle-1",
            maintenant = now,
        )
        assertEquals("claude@serveur-a.r2", verif.message.de.toString())

        // 2) A63 : OrdreSigne.checkDestination accepte le remplaçant `.r2` du contrôleur (pas un autre nom !)
        val cibleR2 = OrdreSigne.checkDestination("claude@serveur-a.r2", zone)
        assertEquals("serveur-a.r2", cibleR2.host)

        // 3) A63 : identifiant_perime propose le remplaçant avec accord dans MainActivity
        val ctx = RuntimeEnvironment.getApplication()
        MaZoneStore(ctx).enregistrerNouvelleZone(zone)
        val controller = Robolectric.buildActivity(MainActivity::class.java).create()
        val activity = controller.get()
        val orderToField = MainActivity::class.java.getDeclaredField("orderTo").apply { isAccessible = true }
        val orderTo = orderToField.get(activity) as EditText
        assertEquals("claude@serveur-a", orderTo.text.toString())

        val client = BusClient(
            ca = zone.caCertificate(),
            identiteMachine = zone.identiteMachine,
            instance = "inst1",
            listener = { st ->
                val renderMethod = MainActivity::class.java.getDeclaredMethod("render", ca.technomagniaque.agentbus.mqtt.BusState::class.java).apply { isAccessible = true }
                renderMethod.invoke(activity, st)
            },
            candidates = { emptyList() },
            internet = { InternetAvailability.Unavailable("test") },
            zone = zone,
        )
        client.enregistrerMessageEnvoyePourTest("msg-perime-1")
        val avisPerime = """{"v":1,"avis":{"id":"msg-perime-1","code":"identifiant_perime","raison":"cet identifiant n'est plus valable ; il a été remplacé par serveur-a.r2"}}""".toByteArray()
        val fauxMsg = Proxy.newProxyInstance(
            Mqtt5Publish::class.java.classLoader,
            arrayOf(Mqtt5Publish::class.java),
        ) { _, m, _ ->
            when (m.name) {
                "getTopic" -> MqttTopic.of("federation/v1/descente/OU=principal,CN=telephone-mob-p4")
                "getPayloadAsBytes" -> avisPerime
                else -> null
            }
        } as Mqtt5Publish
        client.traiterPublicationPourTest(fauxMsg, "organisation-a/passerelle-1")
        Shadows.shadowOf(android.os.Looper.getMainLooper()).idle()

        // Sans accord, orderTo ne change pas tout seul et un dialogue de confirmation s'ouvre
        assertEquals("claude@serveur-a", orderTo.text.toString())
        val dialog = ShadowAlertDialog.getLatestAlertDialog()
        assertNotNull("A63 : un dialogue doit proposer serveur-a.r2 avec accord de l'utilisateur", dialog)
        assertTrue(dialog!!.isShowing)
        dialog.getButton(android.app.AlertDialog.BUTTON_POSITIVE).performClick()
        Shadows.shadowOf(android.os.Looper.getMainLooper()).idle()
        assertEquals("claude@serveur-a.r2", orderTo.text.toString())
        controller.destroy()
    }
}
