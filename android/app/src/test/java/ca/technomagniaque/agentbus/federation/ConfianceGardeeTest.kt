package ca.technomagniaque.agentbus.federation

import ca.technomagniaque.agentbus.bus.CanonicalJson
import ca.technomagniaque.agentbus.crypto.CertificateChainValidator
import ca.technomagniaque.agentbus.mqtt.BusClient
import ca.technomagniaque.agentbus.mqtt.BusState
import ca.technomagniaque.agentbus.mqtt.InternetAvailability
import ca.technomagniaque.agentbus.tls.TestPki
import com.hivemq.client.mqtt.mqtt5.message.publish.Mqtt5Publish
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.asn1.x509.BasicConstraints
import org.bouncycastle.asn1.x509.ExtendedKeyUsage
import org.bouncycastle.asn1.x509.Extension
import org.bouncycastle.asn1.x509.KeyPurposeId
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test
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
 * Vérifie que le client utilise la confiance scellée (distinguant autorité hors ligne `ac_pem`
 * et autorité en ligne `ac_appareils_pem`), et non une confiance reconstruite à partir de `ca_pem`.
 */
class ConfianceGardeeTest {

    private fun emettreFeuille(
        pki: TestPki,
        cn: String,
        ou: String? = null,
    ): Pair<KeyPair, X509Certificate> {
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

    private fun signerEnveloppeRelayee(
        emetteurAgent: Pair<KeyPair, X509Certificate>,
        passerelle: Pair<KeyPair, X509Certificate>,
        now: Instant,
        id: String,
    ): String {
        val corps = CanonicalJson.compact(
            linkedMapOf(
                "v" to 1,
                "id" to id,
                "zone_origine" to "zone-a",
                "organisation" to "organisation-a",
                "zone_destination" to "zone-a",
                "nature" to "donnee",
                "sujet" to "test",
                "de" to "agent@mob-2",
                "vers" to "agent@mob-1",
                "texte" to "bonjour depuis zone-a",
                "fil" to id,
                "reponse_a" to null,
                "donnees" to null,
                "emis" to LectureStricteProtocole.ecrireDateUtc(now),
                "expire" to LectureStricteProtocole.ecrireDateUtc(now.plus(Duration.ofMinutes(5))),
            )
        )
        val sigOrig = Signature.getInstance("SHA256withECDSA").run {
            initSign(emetteurAgent.first.private)
            update(EnveloppeMessage.octetsMessage(corps))
            sign()
        }
        val saut = CanonicalJson.compact(
            linkedMapOf(
                "passerelle" to "passerelle-1",
                "organisation" to "organisation-a",
                "suivant" to "organisation-a/telephone-mob-1",
                "horodatage" to LectureStricteProtocole.ecrireDateUtc(now),
            )
        )
        val sigSaut = Signature.getInstance("SHA256withECDSA").run {
            initSign(passerelle.first.private)
            update(EnveloppeMessage.octetsSaut(corps, sigOrig, saut))
            sign()
        }
        return CanonicalJson.compact(
            linkedMapOf(
                "v" to 1,
                "corps" to corps,
                "signature" to linkedMapOf(
                    "cert_pem" to CertificateChainValidator.toPem(listOf(emetteurAgent.second)),
                    "sig" to Base64.getEncoder().encodeToString(sigOrig),
                ),
                "chemin" to listOf(
                    linkedMapOf(
                        "saut" to saut,
                        "cert_pem" to CertificateChainValidator.toPem(listOf(passerelle.second)),
                        "sig" to Base64.getEncoder().encodeToString(sigSaut),
                    )
                ),
            )
        )
    }

    @Test
    fun busClientAcceptePasserelleHorsLigneEtRefusePasserelleEnLigne() {
        val now = Instant.now().truncatedTo(ChronoUnit.SECONDS)
        val caHorsLigne = TestPki("CA Hors Ligne", "Org A")
        val caAppareils = TestPki("CA Appareils", "Org A")
        val caAppPem = CertificateChainValidator.toPem(listOf(caAppareils.caCert))
        val auteurTel2 = emettreFeuille(caAppareils, "telephone-mob-2", "principal")
        val gwHorsLigne = emettreFeuille(caHorsLigne, "passerelle-1")
        val gwEnLigne = emettreFeuille(caAppareils, "passerelle-1")

        val confJson = TestPki.confianceJsonPourTest(
            organisation = "organisation-a",
            zone = "zone-a",
            controleur = "claude@serveur-a",
            criticite = "standard",
            caAppareils = caAppareils.caCert,
            caHorsLigne = caHorsLigne.caCert,
        )
        val zone = MaZone(
            zoneId = "zone-a",
            nomZone = "Zone A",
            organisationId = "organisation-a",
            nomOrganisation = "Org A",
            caPem = caAppPem,
            caSha256 = CertificateChainValidator.sha256Certificat(caAppareils.caCert),
            identiteMachine = "mob-1",
            serveurInscriptionUrl = "https://join.exemple.org:8443",
            groupe = RattachementGroupe("principal", TypeControleur.PRINCIPAL, "claude@serveur-a"),
            criticite = NiveauCriticite.STANDARD,
            acces = listOf(AccesPasserelle("gw.exemple.org", 8883)),
            inscritLe = now.toString(),
            confianceJson = confJson,
        )

        var etat = BusState()
        val client = BusClient(
            ca = caAppareils.caCert,
            identiteMachine = zone.identiteMachine,
            instance = "inst1",
            listener = { etat = it },
            candidates = { emptyList() },
            internet = { InternetAvailability.Unavailable("test") },
            zone = zone,
        )

        // 1) Passerelle certifiée hors ligne : doit être acceptée.
        val envHl = signerEnveloppeRelayee(auteurTel2, gwHorsLigne, now, "msg-horsligne-1")
        val pubHl = Mqtt5Publish.builder()
            .topic("federation/v1/descente/OU=principal,CN=${zone.cnCertificat}")
            .payload(envHl.toByteArray(Charsets.UTF_8))
            .build()
        client.traiterPublicationPourTest(pubHl, deposantConnexion = "organisation-a/passerelle-1")
        assertEquals(
            "message relayé par passerelle hors ligne doit être accepté (erreur : ${etat.lastError})",
            1,
            etat.inbox.size,
        )

        // 2) Passerelle certifiée par l'autorité en ligne : doit être refusée avec autorite_non_permise.
        val envEnLigne = signerEnveloppeRelayee(auteurTel2, gwEnLigne, now, "msg-enligne-1")
        val pubEnLigne = Mqtt5Publish.builder()
            .topic("federation/v1/descente/OU=principal,CN=${zone.cnCertificat}")
            .payload(envEnLigne.toByteArray(Charsets.UTF_8))
            .build()
        client.traiterPublicationPourTest(pubEnLigne, deposantConnexion = "organisation-a/passerelle-1")
        assertEquals("message relayé par autorité en ligne doit être refusé", 1, etat.inbox.size)
        assertNotNull(etat.lastError)
        assertTrue(
            "erreur attendue 'autorite_non_permise', reçu : ${etat.lastError}",
            etat.lastError!!.contains("autorite_non_permise"),
        )
    }
}
