package ca.technomagniaque.agentbus.bus

import android.widget.EditText
import androidx.work.testing.WorkManagerTestInitHelper
import ca.technomagniaque.agentbus.assistant.CatalogueOutilsFerme
import ca.technomagniaque.agentbus.assistant.PontBusAssistant
import ca.technomagniaque.agentbus.assistant.ResultatEnvoiQuestion
import ca.technomagniaque.agentbus.assistant.ResultatOutil
import ca.technomagniaque.agentbus.crypto.CertificateChainValidator
import ca.technomagniaque.agentbus.crypto.KeyAliases
import ca.technomagniaque.agentbus.federation.AccesPasserelle
import ca.technomagniaque.agentbus.federation.EnveloppeMessage
import ca.technomagniaque.agentbus.federation.ErreurFederationProtocole
import ca.technomagniaque.agentbus.federation.MaZone
import ca.technomagniaque.agentbus.federation.MaZoneStore
import ca.technomagniaque.agentbus.federation.NiveauCriticite
import ca.technomagniaque.agentbus.federation.RattachementGroupe
import ca.technomagniaque.agentbus.federation.TypeControleur
import ca.technomagniaque.agentbus.tls.TestPki
import ca.technomagniaque.agentbus.ui.MainActivity
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.asn1.x509.BasicConstraints
import org.bouncycastle.asn1.x509.ExtendedKeyUsage
import org.bouncycastle.asn1.x509.Extension
import org.bouncycastle.asn1.x509.KeyPurposeId
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.Robolectric
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.Config
import java.math.BigInteger
import java.security.KeyPair
import java.security.SecureRandom
import java.security.Signature
import java.security.cert.X509Certificate
import java.time.Instant
import java.time.temporal.ChronoUnit
import java.util.Date

/**
 * P5 (A54) : téléphone rattaché au groupe `machine-g` d'un sous-contrôleur (`sousctrl@machine-g`)
 * dans une zone dont le contrôleur principal est `claude@serveur-a` :
 * - ordre accepté vers son sous-contrôleur `sousctrl@machine-g` ;
 * - ordre refusé vers le contrôleur principal `claude@serveur-a` (côté client, assistant et passerelle).
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35])
class SousControleurP5Test {

    @Before
    fun initWorkManager() {
        WorkManagerTestInitHelper.initializeTestWorkManager(RuntimeEnvironment.getApplication())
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
    fun telephoneDuGroupeGOrdreAccepteVersSousControleurEtRefuseVersPrincipal() {
        val now = Instant.now().truncatedTo(ChronoUnit.SECONDS)
        val caApp = TestPki("CA App", "organisation-a")
        val caHl = TestPki("CA HL", "organisation-a")
        val machine = "mob-g1"
        val zone = MaZone(
            zoneId = "zone-a",
            nomZone = "Zone A",
            organisationId = "organisation-a",
            nomOrganisation = "Org A",
            caPem = CertificateChainValidator.toPem(listOf(caApp.caCert)),
            caSha256 = CertificateChainValidator.sha256Certificat(caApp.caCert),
            identiteMachine = machine,
            serveurInscriptionUrl = "https://join.exemple.org:8443",
            groupe = RattachementGroupe("machine-g", TypeControleur.SOUS_CONTROLEUR, "sousctrl@machine-g"),
            criticite = NiveauCriticite.STANDARD,
            acces = listOf(AccesPasserelle("gw.exemple.org", 8883)),
            inscritLe = now.toString(),
            confianceJson = TestPki.confianceJsonPourTest("organisation-a", "zone-a", "claude@serveur-a", "standard", caApp.caCert, caHl.caCert),
            controleurGroupe = "sousctrl@machine-g",
        )

        val cleOrdres = emettreFeuille(caApp, KeyAliases.cnOrdres(machine), ou = "machine-g")
        val me = Address("agent", machine, "inst1")

        // 1) Ordre accepté vers son sous-contrôleur machine-g
        val payloadValide = OrdreSigne.build(
            me = me,
            to = "sousctrl@machine-g",
            text = "sauvegarder machine-g",
            zone = zone,
            cert = cleOrdres.second,
            signature = Signature.getInstance("SHA256withECDSA").apply { initSign(cleOrdres.first.private) },
            now = now,
            id = "ord-p5-ok",
        )
        val verifPasserelle = EnveloppeMessage.verifierDepot(
            brut = CanonicalJson.compact(payloadValide),
            confiance = zone.confianceLocale(),
            zone = "zone-a",
            maintenant = now,
            telephone = "organisation-a/${KeyAliases.cnTls(machine)}",
        )
        assertEquals("sousctrl@machine-g", verifPasserelle.message.vers.toString())
        assertEquals("ordre", verifPasserelle.message.nature)

        // 2) Ordre refusé vers le contrôleur principal côté client
        assertThrows(IllegalArgumentException::class.java) {
            OrdreSigne.checkDestination("claude@serveur-a", zone)
        }
        assertThrows(IllegalArgumentException::class.java) {
            OrdreSigne.build(
                me = me,
                to = "claude@serveur-a",
                text = "ordre interdit vers principal",
                zone = zone,
                cert = cleOrdres.second,
                signature = Signature.getInstance("SHA256withECDSA").apply { initSign(cleOrdres.first.private) },
                now = now,
                id = "ord-p5-ko",
            )
        }

        // 3) Enveloppe forgée par ce téléphone OU=machine-g vers le principal -> refusée `pas_controleur` par la passerelle
        val forgeVersPrincipal = EnveloppeMessage.creerJson(
            champsSansVersion = linkedMapOf(
                "id" to "ord-p5-forge",
                "zone_origine" to zone.zoneId,
                "organisation" to zone.organisationId,
                "zone_destination" to zone.zoneId,
                "nature" to "ordre",
                "sujet" to "ordres",
                "de" to me.toString(),
                "vers" to "claude@serveur-a",
                "texte" to "ordre forge vers principal",
                "fil" to "ordres",
                "reponse_a" to null,
                "donnees" to null,
                "emis" to ca.technomagniaque.agentbus.federation.LectureStricteProtocole.ecrireDateUtc(now),
                "expire" to ca.technomagniaque.agentbus.federation.LectureStricteProtocole.ecrireDateUtc(now.plusSeconds(300)),
            ),
            certificat = cleOrdres.second,
            signature = Signature.getInstance("SHA256withECDSA").apply { initSign(cleOrdres.first.private) },
        )
        val errPasserelle = assertThrows(ErreurFederationProtocole::class.java) {
            EnveloppeMessage.verifierDepot(
                brut = forgeVersPrincipal,
                confiance = zone.confianceLocale(),
                zone = "zone-a",
                maintenant = now,
                telephone = "organisation-a/${KeyAliases.cnTls(machine)}",
            )
        }
        assertEquals("pas_controleur", errPasserelle.code)

        // 4) Côté assistant et UI : accepte sousctrl@machine-g, refuse claude@serveur-a, et pré-remplit orderTo
        val pont = object : PontBusAssistant {
            override fun derniersMessages(limite: Int) = emptyList<BusMessage>()
            override fun envoyerQuestionDonnee(destinataire: String, question: String, zoneCible: String?) =
                ResultatEnvoiQuestion.Echec("non utilise")
        }
        val catalogue = CatalogueOutilsFerme(pont = pont, maZone = { zone })
        val resOk = catalogue.executer(
            "preparer_ordre_biometrique",
            mapOf("destinataire" to "sousctrl@machine-g", "texte" to "redemarrer"),
        )
        assertTrue(resOk is ResultatOutil.ConfirmationBiometriqueRequise)
        val resRefus = catalogue.executer(
            "preparer_ordre_biometrique",
            mapOf("destinataire" to "claude@serveur-a", "texte" to "redemarrer"),
        )
        assertTrue("l'assistant doit refuser le contrôleur principal pour un téléphone du groupe G", resRefus is ResultatOutil.Refuse)

        val ctx = RuntimeEnvironment.getApplication()
        MaZoneStore(ctx).enregistrerNouvelleZone(zone)
        val controller = Robolectric.buildActivity(MainActivity::class.java).create()
        val orderToField = MainActivity::class.java.getDeclaredField("orderTo").apply { isAccessible = true }
        assertEquals("sousctrl@machine-g", (orderToField.get(controller.get()) as EditText).text.toString())
        controller.destroy()
    }
}
