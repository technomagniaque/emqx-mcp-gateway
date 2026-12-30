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
import org.junit.Assert.assertFalse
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
import java.time.Instant
import java.util.Base64
import java.util.Date

class RevocationsSansDisqueA99Test {

    @get:Rule
    val tmp = TemporaryFolder()

    private fun issueCert(
        pki: TestPki,
        cn: String,
        ou: String? = null,
    ): Pair<X509Certificate, KeyPair> {
        val kp = TestPki.ecKeyPair()
        val now = System.currentTimeMillis()
        val subject = if (ou != null) X500Name("CN=$cn, OU=$ou, O=${pki.organisation}") else X500Name("CN=$cn, O=${pki.organisation}")
        val builder = JcaX509v3CertificateBuilder(
            X500Name.getInstance(pki.caCert.subjectX500Principal.encoded),
            BigInteger(64, SecureRandom()),
            Date(now - 60_000),
            Date(now + 86_400_000L),
            subject,
            kp.public,
        )
        builder.addExtension(Extension.basicConstraints, true, BasicConstraints(false))
        builder.addExtension(Extension.extendedKeyUsage, false, ExtendedKeyUsage(KeyPurposeId.id_kp_clientAuth))
        val signer = JcaContentSignerBuilder("SHA256withECDSA").build(pki.caKeys.private)
        return JcaX509CertificateConverter().getCertificate(builder.build(signer)) to kp
    }

    private fun signerListe(
        organisation: String,
        mandat: Int,
        version: Int,
        emis: Instant,
        revoques: List<String>,
        pourZone: String?,
        cert: X509Certificate,
        cle: PrivateKey,
    ): String {
        val corps = CanonicalJson.compact(
            linkedMapOf(
                "v" to 1,
                "organisation" to organisation,
                "mandat" to mandat,
                "version" to version,
                "emis" to LectureStricteProtocole.ecrireDateUtc(emis),
                "revoques" to revoques,
                "groupes" to emptyList<String>(),
                "pour_zone" to pourZone,
                "documents_gardes" to emptyList<String>(),
            ),
        )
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

    private fun creerEnveloppe(
        id: String,
        auteurNom: String,
        auteur: Pair<X509Certificate, KeyPair>,
        conn: Pair<X509Certificate, KeyPair>,
        gw: Pair<X509Certificate, KeyPair>,
        telCn: String,
        now: Instant,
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
                "vers" to "telephone@mob-a99",
                "texte" to "Salut",
                "fil" to null,
                "reponse_a" to null,
                "donnees" to null,
                "emis" to LectureStricteProtocole.ecrireDateUtc(now),
                "expire" to LectureStricteProtocole.ecrireDateUtc(now.plusSeconds(300)),
            ),
        )
        val sigOrig = Signature.getInstance("SHA256withECDSA").apply {
            initSign(auteur.second.private)
            update(EnveloppeMessage.octetsMessage(corps))
        }.sign()
        val horo = LectureStricteProtocole.ecrireDateUtc(now)
        val saut1 = CanonicalJson.compact(
            mapOf("passerelle" to "connecteur-zone-a", "organisation" to "organisation-a", "suivant" to "organisation-a/passerelle-gw1", "horodatage" to horo),
        )
        val sigSaut1 = Signature.getInstance("SHA256withECDSA").apply {
            initSign(conn.second.private)
            update(EnveloppeMessage.octetsSaut(corps, sigOrig, saut1))
        }.sign()
        val saut2 = CanonicalJson.compact(
            mapOf("passerelle" to "passerelle-gw1", "organisation" to "organisation-a", "suivant" to "organisation-a/$telCn", "horodatage" to horo),
        )
        val sigSaut2 = Signature.getInstance("SHA256withECDSA").apply {
            initSign(gw.second.private)
            update(EnveloppeMessage.octetsSaut(corps, sigSaut1, saut2))
        }.sign()
        return CanonicalJson.compact(
            mapOf(
                "v" to 1,
                "corps" to corps,
                "signature" to mapOf("cert_pem" to CertificateChainValidator.toPem(listOf(auteur.first)), "sig" to Base64.getEncoder().encodeToString(sigOrig)),
                "chemin" to listOf(
                    mapOf("saut" to saut1, "cert_pem" to CertificateChainValidator.toPem(listOf(conn.first)), "sig" to Base64.getEncoder().encodeToString(sigSaut1)),
                    mapOf("saut" to saut2, "cert_pem" to CertificateChainValidator.toPem(listOf(gw.first)), "sig" to Base64.getEncoder().encodeToString(sigSaut2)),
                ),
            ),
        )
    }

    private fun fauxPublish(topicStr: String, payloadBytes: ByteArray, acks: java.util.concurrent.atomic.AtomicInteger? = null): Mqtt5Publish =
        Proxy.newProxyInstance(
            Mqtt5Publish::class.java.classLoader,
            arrayOf(Mqtt5Publish::class.java),
        ) { _, method, _ ->
            when (method.name) {
                "getTopic" -> MqttTopic.of(topicStr)
                "getPayloadAsBytes" -> payloadBytes
                "acknowledge" -> {
                    acks?.incrementAndGet()
                    null
                }
                else -> null
            }
        } as Mqtt5Publish

    @Test
    fun ecritureImpossible_listeAppliqueeEnMemoireSansPubackEtReecritureRetenteeAuLotSuivant() {
        val caHl = TestPki("CA HL", "organisation-a")
        val caApp = TestPki("CA App", "organisation-a")
        val now = Instant.now()
        val conn = issueCert(caHl, "connecteur-zone-a")
        val gw = issueCert(caHl, "passerelle-gw1")
        val admin = issueCert(caHl, "admin-organisation-a")
        val agentRevoque = issueCert(caApp, "agent-bad", "principal")
        val zone = MaZone(
            zoneId = "zone-a",
            nomZone = "Zone A",
            organisationId = "organisation-a",
            nomOrganisation = "Org A",
            caPem = CertificateChainValidator.toPem(listOf(caApp.caCert)),
            caSha256 = CertificateChainValidator.sha256Certificat(caApp.caCert),
            identiteMachine = "mob-a99",
            serveurInscriptionUrl = "https://join.exemple.org:8443",
            groupe = RattachementGroupe("principal", TypeControleur.PRINCIPAL, "claude@serveur-a"),
            criticite = NiveauCriticite.STANDARD,
            acces = listOf(AccesPasserelle("127.0.0.1", 8883)),
            inscritLe = now.toString(),
            confianceJson = TestPki.confianceJsonPourTest("organisation-a", "zone-a", "claude@serveur-a", "standard", caApp.caCert, caHl.caCert),
        )

        val dir = tmp.newFolder("rev-dir")
        val fichierRev = File(dir, "agentbus-revocations.json")
        // Bloquer l'écriture atomique en plaçant un répertoire non vide à la place du fichier `.tmp`
        val bloqueurTmp = File(dir, "agentbus-revocations.json.tmp").apply {
            mkdirs()
            File(this, "occupant").writeText("plein")
        }

        val etats = mutableListOf<BusState>()
        val client = BusClient(
            ca = zone.caCertificate(),
            identiteMachine = zone.identiteMachine,
            instance = "i-a99",
            listener = { etats += it },
            candidates = { emptyList() },
            internet = { InternetAvailability.Unavailable("test") },
            zone = zone,
            magasinRevocations = MagasinRevocations(fichierRev),
        )

        val revDoc = signerListe(
            "organisation-a",
            1,
            1,
            now.minusSeconds(10),
            listOf(CertificateChainValidator.sha256Certificat(agentRevoque.first)),
            null,
            admin.first,
            admin.second.private,
        )
        val lotPayload = CanonicalJson.compact(linkedMapOf("v" to 1, "revocations" to listOf(revDoc))).toByteArray(Charsets.UTF_8)
        val topicDescente = "federation/v1/descente/OU=principal,CN=${zone.cnCertificat}"

        // 1) Échec d'écriture sur disque : aucun PUBACK, erreur signalée, MAIS confiance mise à jour en mémoire !
        val acks1 = java.util.concurrent.atomic.AtomicInteger(0)
        client.traiterPublicationPourTest(fauxPublish(topicDescente, lotPayload, acks1), "organisation-a/passerelle-gw1")
        assertEquals("A99 : aucun PUBACK ne doit partir quand l'écriture échoue", 0, acks1.get())
        assertTrue(
            "A99 : l'erreur d'écriture doit être signalée : ${etats.lastOrNull()?.lastError}",
            etats.lastOrNull()?.lastError?.contains("stockage", ignoreCase = true) == true ||
                etats.lastOrNull()?.lastError?.contains("écriture", ignoreCase = true) == true ||
                etats.lastOrNull()?.lastError?.contains("disque", ignoreCase = true) == true,
        )

        // 2) Le message signé par l'agent révoqué doit être REFUSÉ (certificat_revoque), même sans disque !
        val env = creerEnveloppe(
            "msg-a99-1",
            "agent@agent-bad",
            agentRevoque,
            conn,
            gw,
            zone.cnCertificat,
            now,
        )
        client.traiterPublicationPourTest(fauxPublish(topicDescente, env.toByteArray(Charsets.UTF_8)), "organisation-a/passerelle-gw1")
        assertTrue("A99 : aucun message d'un auteur révoqué ne doit entrer en boîte", client.chargerInboxPourTest().isEmpty())
        assertTrue(
            "le refus doit indiquer certificat_revoque : ${etats.lastOrNull()?.lastError}",
            etats.lastOrNull()?.lastError?.contains("certificat_revoque") == true,
        )

        // 3) Une fois l'obstacle disque levé, le lot suivant (même identique) retente l'écriture et réussit (PUBACK envoyé).
        bloqueurTmp.deleteRecursively()
        val acks2 = java.util.concurrent.atomic.AtomicInteger(0)
        client.traiterPublicationPourTest(fauxPublish(topicDescente, lotPayload, acks2), "organisation-a/passerelle-gw1")
        assertEquals("A99 : une fois le disque libre, l'écriture doit être retentée et confirmée", 1, acks2.get())
        assertTrue("agentbus-revocations.json doit maintenant exister sur disque", fichierRev.isFile)
        assertEquals(1, MagasinRevocations(fichierRev).documentsGardes().size)
    }
}
