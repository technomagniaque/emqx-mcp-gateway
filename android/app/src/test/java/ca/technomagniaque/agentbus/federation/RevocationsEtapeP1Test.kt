package ca.technomagniaque.agentbus.federation

import ca.technomagniaque.agentbus.bus.Address
import ca.technomagniaque.agentbus.bus.BusProtocol
import ca.technomagniaque.agentbus.mqtt.BusState
import ca.technomagniaque.agentbus.bus.CanonicalJson
import ca.technomagniaque.agentbus.bus.TestVectors
import ca.technomagniaque.agentbus.bus.TestVectors.list
import ca.technomagniaque.agentbus.bus.TestVectors.obj
import ca.technomagniaque.agentbus.crypto.CertificateChainValidator
import ca.technomagniaque.agentbus.mqtt.BusClient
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
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.lang.reflect.Proxy
import java.math.BigInteger
import java.security.KeyPair
import java.security.PrivateKey
import java.security.SecureRandom
import java.security.Signature
import java.security.cert.X509Certificate
import java.time.Instant
import java.util.Base64
import java.util.Date

/**
 * Essai P1 (§ 2) :
 * - rejeu exact des 29 vecteurs partagés `revocations` ;
 * - révocations définitives (non redites dans v2, certificat signataire expiré après émission) ;
 * - jugement hiérarchique (secours -> contrôleur -> sous-contrôleur) et 2 secours ;
 * - persistance sur disque dans [MagasinRevocations] et survie au redémarrage de [BusClient],
 *   avec date de dernière liste affichée dans [BusState].
 */
class RevocationsEtapeP1Test {

    @get:Rule
    val tmp = TemporaryFolder()

    private fun creerZoneEtActeurs(): Triple<MaZone, TestPki, TestPki> {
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
            inscritLe = "2026-12-20T00:00:00Z",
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
        notBefore: Instant = Instant.now().minusSeconds(60),
        notAfter: Instant = Instant.now().plusSeconds(86_400),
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
                "texte" to "Salut",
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

    private fun fauxPublish(topicStr: String, payloadBytes: ByteArray): Mqtt5Publish =
        Proxy.newProxyInstance(
            Mqtt5Publish::class.java.classLoader,
            arrayOf(Mqtt5Publish::class.java),
        ) { _, method, _ ->
            when (method.name) {
                "getTopic" -> com.hivemq.client.mqtt.datatypes.MqttTopic.of(topicStr)
                "getPayloadAsBytes" -> payloadBytes
                else -> null
            }
        } as Mqtt5Publish

    @Test
    fun vecteurs29RevocationsRejouesExactement() {
        val vecteurs = obj(TestVectors.load("vecteurs-enveloppes-v1.json"))
        val conf = ConfianceLocale.depuisJson(obj(vecteurs["confiances"])["complete"] as String)
        val maintenant = LectureStricteProtocole.dateUtcStrict(vecteurs["maintenant"], "maintenant")
        val revs = list(vecteurs["revocations"]).map { obj(it) }
        assertEquals(29, revs.size)

        for (v in revs) {
            val nom = v["nom"] as String
            val doc = v["document"] as String
            val attendu = obj(v["attendu"])
            val valide = attendu["valide"] as Boolean
            if (valide) {
                val silencieuseAttendue = v["silencieuse"] as Boolean
                val liste = Revocations.verifier(doc, conf, maintenant)
                assertEquals("silencieuse pour '$nom'", silencieuseAttendue, liste.silencieuse(maintenant))
            } else {
                val codeAttendu = attendu["code"] as String
                try {
                    Revocations.verifier(doc, conf, maintenant)
                    fail("vecteur revocation '$nom' devait être refusé avec '$codeAttendu'")
                } catch (e: ErreurFederationProtocole) {
                    assertEquals("vecteur revocation '$nom' (message=${e.message})", codeAttendu, e.code)
                }
            }
        }
    }

    @Test
    fun annonceRevocationFalsifieeEstRefuseeEtAuteurRevoqueSurvieAuRedemarrageEtDefinitif() {
        val (zone, caHl, caApp) = creerZoneEtActeurs()
        val maintenant = Instant.now()
        val conn = issueClient(caHl, "connecteur-zone-a")
        val gw = issueClient(caHl, "passerelle-gw1")
        val admin = issueClient(caHl, "admin-organisation-a")
        val agent = issueClient(caApp, "agent-bot1", ou = "principal")

        val topicDescente = "federation/v1/descente/OU=principal,CN=${zone.cnCertificat}"
        val fichierRev = tmp.newFile("revocations.json").apply { delete() }

        var etatCourant = BusState()
        fun nouveauClient(): BusClient = BusClient(
            ca = zone.caCertificate(),
            identiteMachine = zone.identiteMachine,
            instance = "inst1",
            listener = { etatCourant = it },
            candidates = { emptyList() },
            internet = { InternetAvailability.Unavailable("test") },
            zone = zone,
            magasinRevocations = MagasinRevocations(fichierRev),
        )

        val client1 = nouveauClient()

        // 1) Une annonce de révocation invalide remonte une erreur
        client1.traiterPublicationPourTest(
            fauxPublish(topicDescente, """{"v":1,"revocations":["pas du json"]}""".toByteArray(Charsets.UTF_8)),
            "organisation-a/passerelle-gw1",
        )
        assertTrue(
            "une annonce falsifiée doit remonter une erreur : ${etatCourant.lastError}",
            etatCourant.lastError?.contains("Enveloppe rejetée") == true,
        )

        // 2) Avant révocation, l'enveloppe de l'agent est acceptée
        val env1 = creerEnveloppeVersTel(
            id = "msg-avant-rev-1",
            auteurNom = "agent@bot1",
            auteurCert = agent.first,
            auteurCle = agent.second.private,
            connCert = conn.first,
            connCle = conn.second.private,
            gwCert = gw.first,
            gwCle = gw.second.private,
            maintenant = maintenant,
        )
        client1.traiterPublicationPourTest(fauxPublish(topicDescente, env1.toByteArray(Charsets.UTF_8)), "organisation-a/passerelle-gw1")
        assertEquals("avant révocation l'enveloppe doit entrer (err=${etatCourant.lastError})", 1, etatCourant.inbox.size)

        // 3) Annonce v1 révoquant agent-bot1 : refus immédiat + date affichée dans BusState
        val emisV1 = LectureStricteProtocole.ecrireDateUtc(maintenant.minusSeconds(10))
        val revV1 = signerRevocation(
            corpsObj = mapOf(
                "v" to 1,
                "organisation" to "organisation-a",
                "mandat" to 1,
                "version" to 1,
                "emis" to emisV1,
                "revoques" to listOf(ConfianceLocale.empreinte(agent.first)),
                "groupes" to emptyList<String>(),
                "pour_zone" to null,
                "documents_gardes" to emptyList<String>(),
            ),
            cert = admin.first,
            cle = admin.second.private,
        )
        client1.traiterPublicationPourTest(
            fauxPublish(topicDescente, CanonicalJson.compact(mapOf("v" to 1, "revocations" to listOf(revV1))).toByteArray(Charsets.UTF_8)),
            "organisation-a/passerelle-gw1",
        )
        assertEquals(emisV1, etatCourant.derniereRevocation)
        assertFalse(etatCourant.revocationSilencieuse)

        val env2 = creerEnveloppeVersTel(
            id = "msg-apres-rev-2",
            auteurNom = "agent@bot1",
            auteurCert = agent.first,
            auteurCle = agent.second.private,
            connCert = conn.first,
            connCle = conn.second.private,
            gwCert = gw.first,
            gwCle = gw.second.private,
            maintenant = maintenant,
        )
        client1.traiterPublicationPourTest(fauxPublish(topicDescente, env2.toByteArray(Charsets.UTF_8)), "organisation-a/passerelle-gw1")
        assertEquals("un auteur révoqué ne doit plus entrer dans la boîte", 1, etatCourant.inbox.size)
        assertTrue(etatCourant.lastError?.contains("certificat_revoque") == true)

        // 4) Révocation définitive : v2 du même signataire avec revoques=[], puis redémarrage -> toujours refusé !
        val emisV2 = LectureStricteProtocole.ecrireDateUtc(maintenant.minusSeconds(5))
        val revV2Vide = signerRevocation(
            corpsObj = mapOf(
                "v" to 1,
                "organisation" to "organisation-a",
                "mandat" to 1,
                "version" to 2,
                "emis" to emisV2,
                "revoques" to emptyList<String>(),
                "groupes" to emptyList<String>(),
                "pour_zone" to null,
                "documents_gardes" to emptyList<String>(),
            ),
            cert = admin.first,
            cle = admin.second.private,
        )
        client1.traiterPublicationPourTest(
            fauxPublish(topicDescente, CanonicalJson.compact(mapOf("v" to 1, "revocations" to listOf(revV2Vide))).toByteArray(Charsets.UTF_8)),
            "organisation-a/passerelle-gw1",
        )
        assertEquals(emisV2, etatCourant.derniereRevocation)

        // Redémarrage simulé : nouveau BusClient + nouveau MagasinRevocations lisant le même fichier
        etatCourant = BusState()
        val clientApresRedemarrage = nouveauClient()
        val env3 = creerEnveloppeVersTel(
            id = "msg-apres-reboot-3",
            auteurNom = "agent@bot1",
            auteurCert = agent.first,
            auteurCle = agent.second.private,
            connCert = conn.first,
            connCle = conn.second.private,
            gwCert = gw.first,
            gwCle = gw.second.private,
            maintenant = maintenant,
        )
        clientApresRedemarrage.traiterPublicationPourTest(
            fauxPublish(topicDescente, env3.toByteArray(Charsets.UTF_8)),
            "organisation-a/passerelle-gw1",
        )
        assertEquals("après redémarrage, l'auteur révoqué doit rester refusé", 0, etatCourant.inbox.size)
        assertTrue(etatCourant.lastError?.contains("certificat_revoque") == true)
    }

    @Test
    fun listeSigneeParCertificatExpireDepuisEmissionResteDefinitive() {
        val (zone, caHl, caApp) = creerZoneEtActeurs()
        val maintenant = Instant.now()
        val agent = issueClient(caApp, "agent-bot2", ou = "principal")
        // Certificat admin valide pendant [maintenant-45s, maintenant-1s], signé par caHl (notBefore ~ maintenant-60s)
        val adminExpire = issueClient(
            pki = caHl,
            cn = "admin-organisation-a",
            notBefore = maintenant.minusSeconds(45),
            notAfter = maintenant.minusSeconds(1),
        )
        val revExpiree = signerRevocation(
            corpsObj = mapOf(
                "v" to 1,
                "organisation" to "organisation-a",
                "mandat" to 1,
                "version" to 1,
                "emis" to LectureStricteProtocole.ecrireDateUtc(maintenant.minusSeconds(15)),
                "revoques" to listOf(ConfianceLocale.empreinte(agent.first)),
                "groupes" to emptyList<String>(),
                "pour_zone" to null,
                "documents_gardes" to listOf("a".repeat(64)),
            ),
            cert = adminExpire.first,
            cle = adminExpire.second.private,
        )
        val (conf, ecartees) = Revocations.appliquer(zone.confianceLocale(), listOf(revExpiree), maintenant)
        assertTrue(ecartees.isEmpty())
        try {
            conf.verifierCertificat(CertificateChainValidator.toPem(listOf(agent.first)), "organisation-a", maintenant)
            fail("un certificat révoqué par une liste dont le signataire a expiré depuis emis doit être refusé")
        } catch (e: ErreurFederationProtocole) {
            assertEquals("certificat_revoque", e.code)
        }
    }
}
