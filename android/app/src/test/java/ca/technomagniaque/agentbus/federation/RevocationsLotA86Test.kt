package ca.technomagniaque.agentbus.federation

import ca.technomagniaque.agentbus.bus.CanonicalJson
import ca.technomagniaque.agentbus.crypto.CertificateChainValidator
import ca.technomagniaque.agentbus.mqtt.BusClient
import ca.technomagniaque.agentbus.mqtt.BusState
import ca.technomagniaque.agentbus.mqtt.InternetAvailability
import ca.technomagniaque.agentbus.tls.TestPki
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
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.File
import java.lang.reflect.Proxy
import java.math.BigInteger
import java.security.KeyPair
import java.security.PrivateKey
import java.security.SecureRandom
import java.security.Signature
import java.security.cert.X509Certificate
import java.time.Clock
import java.time.Instant
import java.time.ZoneOffset
import java.util.Base64
import java.util.Date
import java.util.concurrent.CopyOnWriteArrayList

class RevocationsLotA86Test {

    @get:Rule
    val tmp = TemporaryFolder()

    private fun creerZoneEtActeurs(maintenant: Instant): Triple<MaZone, TestPki, TestPki> {
        val caHl = TestPki("CA HL", "organisation-a")
        val caApp = TestPki("CA App", "organisation-a")
        val zone = MaZone(
            zoneId = "zone-a",
            nomZone = "Zone A",
            organisationId = "organisation-a",
            nomOrganisation = "Org A",
            caPem = CertificateChainValidator.toPem(listOf(caApp.caCert)),
            caSha256 = CertificateChainValidator.sha256Certificat(caApp.caCert),
            identiteMachine = "mob-a",
            serveurInscriptionUrl = "https://join.exemple.org:8443",
            groupe = RattachementGroupe("principal", TypeControleur.PRINCIPAL, "claude@serveur-a"),
            criticite = NiveauCriticite.STANDARD,
            acces = listOf(AccesPasserelle("gw.exemple.org", 8883)),
            inscritLe = LectureStricteProtocole.ecrireDateUtc(maintenant.minusSeconds(3600)),
            confianceJson = TestPki.confianceJsonPourTest(
                organisation = "organisation-a",
                zone = "zone-a",
                controleur = "claude@serveur-a",
                criticite = "standard",
                caAppareils = caApp.caCert,
                caHorsLigne = caHl.caCert,
            ),
        )
        return Triple(zone, caHl, caApp)
    }

    private fun issueClient(
        pki: TestPki,
        cn: String,
        ou: String? = null,
        notBefore: Instant,
        notAfter: Instant,
    ): Pair<X509Certificate, KeyPair> {
        val kp = TestPki.ecKeyPair()
        val subject = if (ou != null) {
            X500Name("CN=$cn, OU=$ou, O=${pki.organisation}")
        } else {
            X500Name("CN=$cn, O=${pki.organisation}")
        }
        val builder = JcaX509v3CertificateBuilder(
            X500Name.getInstance(pki.caCert.subjectX500Principal.encoded),
            BigInteger(64, SecureRandom()),
            Date.from(notBefore),
            Date.from(notAfter),
            subject,
            kp.public,
        )
        builder.addExtension(Extension.basicConstraints, true, BasicConstraints(false))
        builder.addExtension(Extension.extendedKeyUsage, false, ExtendedKeyUsage(KeyPurposeId.id_kp_clientAuth))
        val signer = JcaContentSignerBuilder("SHA256withECDSA").build(pki.caKeys.private)
        return JcaX509CertificateConverter().getCertificate(builder.build(signer)) to kp
    }

    private fun signerRevocation(
        corpsObj: Map<String, Any?>,
        cert: X509Certificate,
        cle: PrivateKey,
    ): String {
        val corps = CanonicalJson.compact(corpsObj)
        val sig = Signature.getInstance("SHA256withECDSA").apply {
            initSign(cle)
            update(("agentbus-revocations-v1\n$corps").toByteArray(Charsets.UTF_8))
        }.sign()
        return CanonicalJson.compact(
            mapOf(
                "corps" to corps,
                "cert_pem" to CertificateChainValidator.toPem(listOf(cert)),
                "sig" to Base64.getEncoder().encodeToString(sig),
            ),
        )
    }

    private fun creerEnveloppeVersTel(
        id: String,
        auteurNom: String,
        auteurCert: X509Certificate,
        auteurCle: PrivateKey,
        connCert: X509Certificate,
        connCle: PrivateKey,
        gwCert: X509Certificate,
        gwCle: PrivateKey,
        maintenant: Instant,
    ): String {
        val corps = CanonicalJson.compact(
            mapOf(
                "v" to 1,
                "id" to id,
                "zone_origine" to "zone-a",
                "organisation" to "organisation-a",
                "zone_destination" to "zone-a",
                "nature" to "donnee",
                "sujet" to "info/test",
                "de" to auteurNom,
                "vers" to "telephone@mob-a",
                "texte" to "Message auteur revoque",
                "fil" to null,
                "reponse_a" to null,
                "donnees" to null,
                "emis" to LectureStricteProtocole.ecrireDateUtc(maintenant),
                "expire" to LectureStricteProtocole.ecrireDateUtc(maintenant.plusSeconds(300)),
            ),
        )
        val sigOrig = Signature.getInstance("SHA256withECDSA").apply {
            initSign(auteurCle)
            update(EnveloppeMessage.octetsMessage(corps))
        }.sign()
        val horo = LectureStricteProtocole.ecrireDateUtc(maintenant)
        val saut1 = CanonicalJson.compact(
            mapOf(
                "passerelle" to "connecteur-zone-a",
                "organisation" to "organisation-a",
                "suivant" to "organisation-a/passerelle-gw1",
                "horodatage" to horo,
            ),
        )
        val sigSaut1 = Signature.getInstance("SHA256withECDSA").apply {
            initSign(connCle)
            update(EnveloppeMessage.octetsSaut(corps, sigOrig, saut1))
        }.sign()
        val saut2 = CanonicalJson.compact(
            mapOf(
                "passerelle" to "passerelle-gw1",
                "organisation" to "organisation-a",
                "suivant" to "organisation-a/telephone-mob-a",
                "horodatage" to horo,
            ),
        )
        val sigSaut2 = Signature.getInstance("SHA256withECDSA").apply {
            initSign(gwCle)
            update(EnveloppeMessage.octetsSaut(corps, sigSaut1, saut2))
        }.sign()
        return CanonicalJson.compact(
            mapOf(
                "v" to 1,
                "corps" to corps,
                "signature" to mapOf(
                    "cert_pem" to CertificateChainValidator.toPem(listOf(auteurCert)),
                    "sig" to Base64.getEncoder().encodeToString(sigOrig),
                ),
                "chemin" to listOf(
                    mapOf(
                        "saut" to saut1,
                        "cert_pem" to CertificateChainValidator.toPem(listOf(connCert)),
                        "sig" to Base64.getEncoder().encodeToString(sigSaut1),
                    ),
                    mapOf(
                        "saut" to saut2,
                        "cert_pem" to CertificateChainValidator.toPem(listOf(gwCert)),
                        "sig" to Base64.getEncoder().encodeToString(sigSaut2),
                    ),
                ),
            ),
        )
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

    private fun verifierLotDansLesDeuxOrdres(avecMagasin: Boolean) {
        val now = Instant.now().truncatedTo(java.time.temporal.ChronoUnit.SECONDS)
        val debut = now.minusSeconds(3600)
        val fin = now.plusSeconds(86_400)
        val (zone, caHl, caApp) = creerZoneEtActeurs(now)

        val (ctrlCert, ctrlKp) = issueClient(caHl, "controleur-zone-a", notBefore = debut, notAfter = fin)
        val (connCert, connKp) = issueClient(caHl, "connecteur-zone-a", notBefore = debut, notAfter = fin)
        val (gwCert, gwKp) = issueClient(caHl, "passerelle-gw1", notBefore = debut, notAfter = fin)
        val (auteurCert, auteurKp) = issueClient(caApp, "agent-alice", ou = "principal", notBefore = debut, notAfter = fin)

        // Bonne liste signée par le contrôleur de zone : révoque agent-alice
        val listeBonne = signerRevocation(
            mapOf(
                "v" to 1,
                "organisation" to "organisation-a",
                "mandat" to 1,
                "version" to 1,
                "emis" to LectureStricteProtocole.ecrireDateUtc(now),
                "revoques" to listOf(ConfianceLocale.empreinte(auteurCert)),
                "groupes" to emptyList<String>(),
                "pour_zone" to "zone-a",
                "documents_gardes" to emptyList<String>(),
            ),
            ctrlCert,
            ctrlKp.private,
        )

        // Liste refusée (ex. autre autorité / certificat non reconnu comme dans l'intérim ou signature invalide)
        val autreCa = TestPki("CA Inconnue", "organisation-a")
        val (intrusCert, intrusKp) = issueClient(autreCa, "controleur-zone-a", notBefore = debut, notAfter = fin)
        val listeRefusee = signerRevocation(
            mapOf(
                "v" to 1,
                "organisation" to "organisation-a",
                "mandat" to 2,
                "version" to 1,
                "emis" to LectureStricteProtocole.ecrireDateUtc(now),
                "revoques" to emptyList<String>(),
                "groupes" to emptyList<String>(),
                "pour_zone" to "zone-a",
                "documents_gardes" to emptyList<String>(),
            ),
            intrusCert,
            intrusKp.private,
        )

        val ordres = listOf(
            "refusee_puis_bonne" to listOf(listeRefusee, listeBonne),
            "bonne_puis_refusee" to listOf(listeBonne, listeRefusee),
        )
        val topicDescente = "federation/v1/descente/OU=principal,CN=${zone.cnCertificat}"

        for ((label, docs) in ordres) {
            val etats = CopyOnWriteArrayList<BusState>()
            val magasin = if (avecMagasin) {
                MagasinRevocations(File(tmp.root, "rev-${avecMagasin}-$label.json"))
            } else null

            val client = BusClient(
                ca = zone.caCertificate(),
                identiteMachine = zone.identiteMachine,
                instance = "inst1",
                listener = { etats += it },
                candidates = { emptyList() },
                internet = { InternetAvailability.Unavailable("test") },
                zone = zone,
                antiRejeu = RegistreAntiRejeu(),
                magasinRevocations = magasin,
                clock = Clock.fixed(now, ZoneOffset.UTC),
            )

            val payloadRev = CanonicalJson.compact(mapOf("v" to 1, "revocations" to docs))
            client.traiterPublicationPourTest(fauxPublish(topicDescente, payloadRev), "organisation-a/passerelle-gw1")

            assertNotNull("($label, magasin=$avecMagasin) : derniereRevocation attendue", etats.lastOrNull()?.derniereRevocation)
            assertTrue(
                "($label, magasin=$avecMagasin) : la liste refusée doit être signalée : ${etats.lastOrNull()?.lastError}",
                etats.lastOrNull()?.lastError?.contains("écartée", ignoreCase = true) == true ||
                    etats.lastOrNull()?.lastError?.contains("certificat_non_reconnu", ignoreCase = true) == true,
            )

            val env = creerEnveloppeVersTel(
                id = "msg-a86-$label-$avecMagasin",
                auteurNom = "agent@alice/1",
                auteurCert = auteurCert,
                auteurCle = auteurKp.private,
                connCert = connCert,
                connCle = connKp.private,
                gwCert = gwCert,
                gwCle = gwKp.private,
                maintenant = now,
            )
            client.traiterPublicationPourTest(fauxPublish(topicDescente, env), "organisation-a/passerelle-gw1")

            assertTrue(
                "A86 ($label, magasin=$avecMagasin) : le message de l'auteur révoqué doit être refusé ; inbox=${client.chargerInboxPourTest()}",
                client.chargerInboxPourTest().isEmpty(),
            )
            assertTrue(
                "A86 ($label, magasin=$avecMagasin) : rejet certificat_revoque attendu : ${etats.lastOrNull()?.lastError}",
                etats.lastOrNull()?.lastError?.contains("certificat_revoque") == true,
            )
        }
    }

    @Test
    fun listeRefuseeNeBloquePasLesBonnesDansLesDeuxOrdresAvecOuSansMagasin() {
        verifierLotDansLesDeuxOrdres(avecMagasin = true)
        verifierLotDansLesDeuxOrdres(avecMagasin = false)
    }
}
