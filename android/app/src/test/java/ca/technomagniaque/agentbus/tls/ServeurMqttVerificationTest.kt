package ca.technomagniaque.agentbus.tls

import ca.technomagniaque.agentbus.bus.CanonicalJson
import ca.technomagniaque.agentbus.bus.TestVectors
import ca.technomagniaque.agentbus.bus.TestVectors.list
import ca.technomagniaque.agentbus.bus.TestVectors.obj
import ca.technomagniaque.agentbus.crypto.CertificateChainValidator
import ca.technomagniaque.agentbus.federation.ConfianceLocale
import ca.technomagniaque.agentbus.federation.EnveloppeMessage
import ca.technomagniaque.agentbus.federation.ErreurFederationProtocole
import ca.technomagniaque.agentbus.federation.LectureStricteProtocole
import ca.technomagniaque.agentbus.mqtt.Endpoint
import ca.technomagniaque.agentbus.mqtt.InternetAccess
import ca.technomagniaque.agentbus.mqtt.MqttClients
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.asn1.x509.BasicConstraints
import org.bouncycastle.asn1.x509.ExtendedKeyUsage
import org.bouncycastle.asn1.x509.Extension
import org.bouncycastle.asn1.x509.KeyPurposeId
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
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
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.ExecutionException
import java.util.concurrent.TimeUnit

/**
 * Vérifie `ConfianceLocale.verifierServeur` sur les 8 vecteurs `serveurs_mqtt`,
 * la connexion TLS à une passerelle certifiée hors ligne sans comparaison d'adresse,
 * le refus avant CONNECT d'un serveur non conforme, et le déposant obligatoire.
 */
class ServeurMqttVerificationTest {

    private val docServeurs = obj(TestVectors.load("vecteurs-serveurs-mqtt.json"))
    private val maintenantVecteurs = Instant.parse(docServeurs["maintenant"] as String)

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

    private fun signerEnveloppe(
        auteur: Pair<KeyPair, X509Certificate>,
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
                "texte" to "salut",
                "fil" to id,
                "reponse_a" to null,
                "donnees" to null,
                "emis" to LectureStricteProtocole.ecrireDateUtc(now),
                "expire" to LectureStricteProtocole.ecrireDateUtc(now.plus(Duration.ofMinutes(5))),
            )
        )
        val sigOrig = Signature.getInstance("SHA256withECDSA").run {
            initSign(auteur.first.private)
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
                    "cert_pem" to CertificateChainValidator.toPem(listOf(auteur.second)),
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
    fun deposantAbsentEstRefuse() {
        val now = Instant.now().truncatedTo(ChronoUnit.SECONDS)
        val caHl = TestPki("CA HL", "Org A")
        val caApp = TestPki("CA App", "Org A")
        val auteur = emettreFeuille(caApp, "telephone-mob-2", "principal")
        val passerelle = emettreFeuille(caHl, "passerelle-1")
        val conf = ConfianceLocale.depuisJson(
            TestPki.confianceJsonPourTest("organisation-a", "zone-a", "claude@serveur-a", "standard", caApp.caCert, caHl.caCert)
        )
        val env = signerEnveloppe(auteur, passerelle, now, "msg-sans-dep-1")
        try {
            EnveloppeMessage.verifierReceptionTelephone(
                brut = env,
                confiance = conf,
                moi = "organisation-a/telephone-mob-1",
                zone = "zone-a",
                deposant = null,
                maintenant = now,
            )
            fail("un message reçu sans déposant TLS vérifié devait être refusé")
        } catch (e: ErreurFederationProtocole) {
            assertEquals("deposant_incoherent", e.code)
        }
        try {
            EnveloppeMessage.verifierReceptionTelephone(
                brut = env,
                confiance = conf,
                moi = "organisation-a/telephone-mob-1",
                zone = "zone-a",
                deposant = "organisation-a/passerelle-2",
                maintenant = now,
            )
            fail("un message déposé par une autre passerelle que le dernier saut devait être refusé")
        } catch (e: ErreurFederationProtocole) {
            assertEquals("deposant_incoherent", e.code)
        }
    }

    @Test
    fun restrictionTlsMqttNeComparePasAdresse() {
        val caHl = TestPki("CA HL", "Org A")
        val provider = PostQuantumTls.jsseProvider(null)
        val ssl = PostQuantumTls.sslContext(caHl.caCert, null, provider)
        val engine = ssl.createSSLEngine("autre-adresse.exemple.net", 8883)
        PostQuantumTls.restrict(engine, verifierHote = false)
        assertNull("le nom d'hôte ne doit pas être comparé pour une passerelle MQTT", engine.sslParameters.endpointIdentificationAlgorithm)
    }

    @Test
    fun huitVecteursServeursMqttConformes() {
        val confiances = obj(docServeurs["confiances"])
        val cas = list(docServeurs["serveurs_mqtt"]).map { obj(it) }
        assertEquals(8, cas.size)
        for (c in cas) {
            val nom = c["nom"] as String
            val conf = ConfianceLocale.depuisJson(confiances[c["confiance"] as String] as String)
            val org = c["organisation"] as String
            val pem = c["cert_pem"] as String
            val attendu = obj(c["attendu"])
            val valide = attendu["valide"] as Boolean
            if (valide) {
                assertEquals("vecteur '$nom'", attendu["nom"] as String, conf.verifierServeur(pem, org, maintenantVecteurs))
            } else {
                val codeAttendu = attendu["code"] as String
                try {
                    conf.verifierServeur(pem, org, maintenantVecteurs)
                    fail("vecteur '$nom' devait être refusé avec '$codeAttendu'")
                } catch (e: ErreurFederationProtocole) {
                    assertEquals("vecteur '$nom'", codeAttendu, e.code)
                }
            }
        }
    }

    @Test
    fun serveurHorsLigneJointParAutreAdresseEstAccepteEtServeurNonPasserelleRefuseAvantConnect() {
        val caHl = TestPki("CA HL", "Org A")
        val caApp = TestPki("CA App", "Org A")
        val conf = ConfianceLocale.depuisJson(
            TestPki.confianceJsonPourTest("organisation-a", "zone-a", "claude@serveur-a", "standard", caApp.caCert, caHl.caCert)
        )
        val tel = caApp.client("telephone-mob-1")
        val access = InternetAccess(
            identity = ClientIdentity(
                alias = "telephone-mob-1-tls",
                privateKey = { FakeStrongBox.OpaqueKey(tel.keyPair.private) },
                chain = { arrayOf(tel.certificate, caApp.caCert) },
            ),
            alternateSigner = FakeStrongBox.provider,
        )

        // 1) Serveur passerelle-1 certifié hors ligne, joint via 127.0.0.1 (autre adresse que son CN).
        val srvValide = caHl.server("passerelle-1")
        val handshakes = CopyOnWriteArrayList<TlsHandshakeInfo>()
        val rejections = CopyOnWriteArrayList<String>()
        FakeTlsBroker(caHl, srvValide, arrayOf(PostQuantumTls.GROUP), needClientAuth = false).use { broker ->
            val client = MqttClients.internet(
                endpoint = Endpoint("127.0.0.1", broker.port, mutualTls = true, label = "gw"),
                clientId = "telephone-mob-1-inst",
                ca = caApp.caCert,
                access = access,
                onHandshake = { handshakes += it },
                onRejected = { rejections += it },
                trustAnchors = conf.organisations.getValue("organisation-a").ancres,
                verifierHote = false,
                verifierServeur = { cert -> conf.verifierServeur(EnveloppeMessage.certPem(cert), "organisation-a", Instant.now()) },
            )
            try {
                client.connectWith().cleanStart(true).send().get(20, TimeUnit.SECONDS)
            } catch (_: ExecutionException) {
                // FakeTlsBroker coupe après réception de CONNECT.
            } finally {
                client.disconnect()
            }
            val r = broker.result.get(20, TimeUnit.SECONDS)
            assertTrue("CONNECT attendu après vérification du serveur hors ligne", r.firstBytes.isNotEmpty())
            assertEquals(1, handshakes.size)
            assertEquals("organisation-a/passerelle-1", handshakes[0].peerNomQualifie)
            assertTrue(rejections.isEmpty())
        }

        // 2) Serveur signé hors ligne mais au mauvais CN (connecteur-zone-a) : refusé avant tout paquet CONNECT.
        val srvConnecteur = caHl.server("connecteur-zone-a")
        val handshakes2 = CopyOnWriteArrayList<TlsHandshakeInfo>()
        val rejections2 = CopyOnWriteArrayList<String>()
        FakeTlsBroker(caHl, srvConnecteur, arrayOf(PostQuantumTls.GROUP), needClientAuth = false).use { broker ->
            val client = MqttClients.internet(
                endpoint = Endpoint("127.0.0.1", broker.port, mutualTls = true, label = "gw"),
                clientId = "telephone-mob-1-inst",
                ca = caApp.caCert,
                access = access,
                onHandshake = { handshakes2 += it },
                onRejected = { rejections2 += it },
                trustAnchors = conf.organisations.getValue("organisation-a").ancres,
                verifierHote = false,
                verifierServeur = { cert -> conf.verifierServeur(EnveloppeMessage.certPem(cert), "organisation-a", Instant.now()) },
            )
            try {
                client.connectWith().cleanStart(true).send().get(20, TimeUnit.SECONDS)
                fail("un serveur non-passerelle devait être refusé")
            } catch (_: ExecutionException) {
            } finally {
                client.disconnect()
            }
            val r = broker.result.get(20, TimeUnit.SECONDS)
            assertEquals("aucun octet CONNECT ne doit partir vers un serveur refusé", 0, r.firstBytes.size)
            assertTrue(handshakes2.isEmpty())
            assertTrue(rejections2.any { it.contains("passerelle") })
        }
    }
}
