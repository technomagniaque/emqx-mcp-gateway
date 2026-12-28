package ca.technomagniaque.agentbus.provisionnement

import ca.technomagniaque.agentbus.assistant.CatalogueOutilsFerme
import ca.technomagniaque.agentbus.assistant.PontBusAssistant
import ca.technomagniaque.agentbus.assistant.ResultatEnvoiQuestion
import ca.technomagniaque.agentbus.assistant.ResultatOutil
import ca.technomagniaque.agentbus.bus.Address
import ca.technomagniaque.agentbus.bus.AgentPresence
import ca.technomagniaque.agentbus.bus.BusMessage
import ca.technomagniaque.agentbus.bus.BusProtocol
import ca.technomagniaque.agentbus.bus.CanonicalJson
import ca.technomagniaque.agentbus.crypto.CertificateChainValidator
import ca.technomagniaque.agentbus.crypto.KeyAliases
import ca.technomagniaque.agentbus.crypto.NiveauMaterielCle
import ca.technomagniaque.agentbus.crypto.Pkcs10CsrBuilder
import ca.technomagniaque.agentbus.federation.AccesPasserelle
import ca.technomagniaque.agentbus.federation.ConfianceLocale
import ca.technomagniaque.agentbus.federation.EnveloppeMessage
import ca.technomagniaque.agentbus.federation.LectureStricteProtocole
import ca.technomagniaque.agentbus.federation.MaZone
import ca.technomagniaque.agentbus.federation.NiveauCriticite
import ca.technomagniaque.agentbus.federation.RattachementGroupe
import ca.technomagniaque.agentbus.federation.TypeControleur
import ca.technomagniaque.agentbus.mqtt.BusClient
import ca.technomagniaque.agentbus.mqtt.BusService
import ca.technomagniaque.agentbus.mqtt.BusState
import ca.technomagniaque.agentbus.mqtt.InternetAvailability
import ca.technomagniaque.agentbus.tls.ClientIdentity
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
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.math.BigInteger
import java.security.KeyPair
import java.security.Provider
import java.security.PublicKey
import java.security.SecureRandom
import java.security.Signature
import java.security.cert.X509Certificate
import java.time.Clock
import java.time.Duration
import java.time.Instant
import java.time.ZoneOffset
import java.time.temporal.ChronoUnit
import java.util.Base64
import java.util.Date

/**
 * Tests de l'étape 7 :
 * - deux organisations dans la même zone avec le même `id` donnent 2 messages distincts ;
 * - `BusService.send` refuse si déconnecté ;
 * - `agent@*` donne un refus lisible au lieu d'une exception non attrapée ;
 * - erreur HTTP 500 illisible conserve `demandeEnAttente` pour renvoyer exactement les mêmes octets ;
 * - `renouvelerSiNecessaire` devant un certificat TLS intercepté rend un refus non définitif.
 */
class PetitsRestesEtape7Test {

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
    fun deuxOrganisationsMemeZoneMemeIdDonnentDeuxMessagesDistincts() {
        val now = Instant.now().truncatedTo(ChronoUnit.SECONDS)
        val caHlA = TestPki("CA HL A", "Org A")
        val caAppA = TestPki("CA App A", "Org A")
        val caHlB = TestPki("CA HL B", "Org B")
        val caAppB = TestPki("CA App B", "Org B")

        val confJsonDeuxOrgs = CanonicalJson.compact(
            linkedMapOf(
                "v" to 1,
                "organisations" to linkedMapOf(
                    "organisation-a" to linkedMapOf(
                        "ac_pem" to CertificateChainValidator.toPem(listOf(caHlA.caCert)),
                        "ac_appareils_pem" to CertificateChainValidator.toPem(listOf(caAppA.caCert)),
                        "revoquee" to false,
                    ),
                    "organisation-b" to linkedMapOf(
                        "ac_pem" to CertificateChainValidator.toPem(listOf(caHlB.caCert)),
                        "ac_appareils_pem" to CertificateChainValidator.toPem(listOf(caAppB.caCert)),
                        "revoquee" to false,
                    ),
                ),
                "zones" to linkedMapOf(
                    "zone-ab" to linkedMapOf(
                        "organisations" to listOf("organisation-a", "organisation-b"),
                        "criticite" to "standard",
                        "controleurs" to linkedMapOf(
                            "organisation-a" to "claude@serveur-a",
                            "organisation-b" to "claude@serveur-b",
                        ),
                    )
                ),
                "certificats_revoques" to emptyList<String>(),
            )
        )
        // MaZone conserve la confiance réduite à une seule zone (ici 2 organisations dans zone-ab).
        val zone = MaZone(
            zoneId = "zone-ab",
            nomZone = "Zone AB",
            organisationId = "organisation-a",
            nomOrganisation = "Org A",
            caPem = CertificateChainValidator.toPem(listOf(caAppA.caCert)),
            caSha256 = CertificateChainValidator.sha256Certificat(caAppA.caCert),
            identiteMachine = "mob-1",
            serveurInscriptionUrl = "https://join.exemple.org:8443",
            groupe = RattachementGroupe("principal", TypeControleur.PRINCIPAL, "claude@serveur-a"),
            criticite = NiveauCriticite.STANDARD,
            acces = listOf(AccesPasserelle("gw.exemple.org", 8883)),
            inscritLe = now.toString(),
            confianceJson = confJsonDeuxOrgs,
        )

        val auteurA = emettreFeuille(caAppA, "telephone-mob-a", "principal")
        val auteurB = emettreFeuille(caAppB, "telephone-mob-b", "principal")
        val gwA = emettreFeuille(caHlA, "passerelle-1")
        val gwB = emettreFeuille(caHlB, "passerelle-2")

        fun env(org: String, auteur: Pair<KeyPair, X509Certificate>): String {
            val corps = CanonicalJson.compact(
                linkedMapOf(
                    "v" to 1,
                    "id" to "id-commun-meme-zone",
                    "zone_origine" to "zone-ab",
                    "organisation" to org,
                    "zone_destination" to "zone-ab",
                    "nature" to "donnee",
                    "sujet" to "test",
                    "de" to if (org == "organisation-a") "agent@mob-a" else "agent@mob-b",
                    "vers" to "agent@mob-1",
                    "texte" to "msg de $org",
                    "fil" to null,
                    "reponse_a" to null,
                    "donnees" to null,
                    "emis" to LectureStricteProtocole.ecrireDateUtc(now),
                    "expire" to LectureStricteProtocole.ecrireDateUtc(now.plus(Duration.ofMinutes(5))),
                )
            )
            val sigO = Signature.getInstance("SHA256withECDSA").run {
                initSign(auteur.first.private)
                update(EnveloppeMessage.octetsMessage(corps))
                sign()
            }
            val sauts = mutableListOf<Map<String, Any?>>()
            var sigPrec = sigO
            if (org == "organisation-b") {
                val sB = CanonicalJson.compact(
                    linkedMapOf(
                        "passerelle" to "passerelle-2",
                        "organisation" to "organisation-b",
                        "suivant" to "organisation-a/passerelle-1",
                        "horodatage" to LectureStricteProtocole.ecrireDateUtc(now),
                    )
                )
                val sigB = Signature.getInstance("SHA256withECDSA").run {
                    initSign(gwB.first.private)
                    update(EnveloppeMessage.octetsSaut(corps, sigPrec, sB))
                    sign()
                }
                sauts += linkedMapOf(
                    "saut" to sB,
                    "cert_pem" to CertificateChainValidator.toPem(listOf(gwB.second)),
                    "sig" to Base64.getEncoder().encodeToString(sigB),
                )
                sigPrec = sigB
            }
            val saut = CanonicalJson.compact(
                linkedMapOf(
                    "passerelle" to "passerelle-1",
                    "organisation" to "organisation-a",
                    "suivant" to "organisation-a/telephone-mob-1",
                    "horodatage" to LectureStricteProtocole.ecrireDateUtc(now),
                )
            )
            val sigS = Signature.getInstance("SHA256withECDSA").run {
                initSign(gwA.first.private)
                update(EnveloppeMessage.octetsSaut(corps, sigPrec, saut))
                sign()
            }
            sauts += linkedMapOf(
                "saut" to saut,
                "cert_pem" to CertificateChainValidator.toPem(listOf(gwA.second)),
                "sig" to Base64.getEncoder().encodeToString(sigS),
            )
            return CanonicalJson.compact(
                linkedMapOf(
                    "v" to 1,
                    "corps" to corps,
                    "signature" to linkedMapOf(
                        "cert_pem" to CertificateChainValidator.toPem(listOf(auteur.second)),
                        "sig" to Base64.getEncoder().encodeToString(sigO),
                    ),
                    "chemin" to sauts,
                )
            )
        }

        var etat = BusState()
        val client = BusClient(
            ca = caAppA.caCert,
            identiteMachine = "mob-1",
            instance = "inst1",
            listener = { etat = it },
            candidates = { emptyList() },
            internet = { InternetAvailability.Unavailable("test") },
            zone = zone,
        )
        val topic = "federation/v1/descente/${zone.cnCertificat}"
        client.traiterPublicationPourTest(Mqtt5Publish.builder().topic(topic).payload(env("organisation-a", auteurA).toByteArray()).build(), "organisation-a/passerelle-1")
        client.traiterPublicationPourTest(Mqtt5Publish.builder().topic(topic).payload(env("organisation-b", auteurB).toByteArray()).build(), "organisation-a/passerelle-1")
        assertEquals("deux organisations dans la même zone avec le même id doivent livrer 2 messages (err=${etat.lastError})", 2, etat.inbox.size)
        assertEquals(setOf("organisation-a", "organisation-b"), etat.inbox.map { it.organisation }.toSet())
    }

    @Test
    fun busServiceSendRefuseQuandDeconnecteEtJokerDonneRefusLisible() {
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
        val client = BusClient(
            ca = caApp.caCert,
            identiteMachine = "mob-1",
            instance = "inst1",
            listener = {},
            candidates = { emptyList() },
            internet = { InternetAvailability.Unavailable("test") },
            zone = zone,
        )
        BusService.preparerSessionPourTest(client)
        assertFalse("BusService.send doit retourner false si le client est déconnecté", BusService.send("agent@serveur-a", "bonjour"))

        val catalogue = CatalogueOutilsFerme(
            pont = object : PontBusAssistant {
                override fun agentsEnLigne(): List<AgentPresence> = emptyList()
                override fun derniersMessages(limite: Int): List<BusMessage> = emptyList()
                override fun envoyerQuestionDonnee(destinataire: String, question: String, zoneCible: String?): ResultatEnvoiQuestion =
                    if (BusService.send(destinataire, question, zoneCible)) ResultatEnvoiQuestion.Envoye("local")
                    else ResultatEnvoiQuestion.Echec("non connecté")
                override fun appelerSupervisionLecture(outil: String, parametres: Map<String, String>) = ""
            },
            maZone = { zone },
        )
        val resJoker = catalogue.executer(
            CatalogueOutilsFerme.OUTIL_INTERROGER_AGENT,
            mapOf("destinataire" to "agent@*", "question" to "bonjour"),
        )
        assertTrue("agent@* doit retourner un Refus lisible sans exception, reçu : $resJoker", resJoker is ResultatOutil.Refuse)
    }

    @Test
    fun erreur500IllisibleConserveLaDemandeEtRenouvellementIntercepteEstNonDefinitif() {
        val now = Instant.now().truncatedTo(ChronoUnit.SECONDS)
        val clock = Clock.fixed(now, ZoneOffset.UTC)
        val caApp = TestPki("CA App", "Org A")
        val caHl = TestPki("CA HL", "Org A")
        val srvCert = caApp.server("join.exemple.org")
        val code = "ABCDEFGHJKMNPQRS"
        val lien = LienInvitation("https://join.exemple.org:8443", code, null)
        val cle = lien.deriverCle()

        val cles = mutableMapOf<String, Pair<KeyPair, X509Certificate>>()
        val pairs = linkedMapOf<String, KeyPair>()
        val fournisseur = { m: String ->
            object : FournisseurClesInscription {
                override val identiteMachine = m
                override fun existe(alias: String) = pairs.containsKey(alias)
                override fun estInvalidee(alias: String) = false
                override fun estCertifieeEnService(alias: String) = cles.containsKey(alias)
                override fun assurerCleMaterielle(alias: String, defi: ByteArray): NiveauMaterielCle {
                    pairs.getOrPut(alias) { TestPki.ecKeyPair() }
                    return NiveauMaterielCle.STRONGBOX
                }
                override fun niveauMateriel(alias: String) = NiveauMaterielCle.STRONGBOX
                override fun construireCsrPem(alias: String): String {
                    val kp = pairs.getValue(alias)
                    val sig = Signature.getInstance("SHA256withECDSA").apply { initSign(kp.private) }
                    return Pkcs10CsrBuilder.toPem(Pkcs10CsrBuilder.buildDer(KeyAliases.commonName(m, alias), kp.public, sig))
                }
                override fun clePublique(alias: String): PublicKey = pairs.getValue(alias).public
                override fun certificatActuel(alias: String): X509Certificate? = cles[alias]?.second
                override fun importerChaine(alias: String, chaine: Array<X509Certificate>) {
                    cles[alias] = pairs.getValue(alias) to chaine.first()
                }
            }
        }

        val demandesEnvoyees = mutableListOf<ByteArray>()
        var phaseInscrire = 0 // 0=perdue, 1=500 illisible, 2=200 OK
        val transport = object : TransportHttpsInscription {
            override fun postOuverture(url: String, chemin: String, corpsOctets: ByteArray, maxReponseOctets: Int): ReponseHttpsBrute {
                val req = CanonicalJson.parseStrictObject(String(corpsOctets))
                val (confJson, sceau) = TestPki.confianceScelleePourTest(code, "organisation-a", "zone-a", "claude@serveur-a", "standard", caApp.caCert, caHl.caCert)
                val corps = CanonicalJson.compact(
                    linkedMapOf(
                        "id" to "ABCD",
                        "nonce" to req["nonce"],
                        "defi" to Base64.getEncoder().encodeToString(ByteArray(32) { 9 }),
                        "expire" to now.plus(Duration.ofHours(1)).toString(),
                        "type" to "telephone",
                        "machine" to "mob-64",
                        "ca_pem" to CertificateChainValidator.toPem(listOf(caApp.caCert)),
                        "zone" to "zone-a",
                        "nom_zone" to "Zone A",
                        "organisation" to "organisation-a",
                        "nom_organisation" to "Org A",
                        "criticite" to "standard",
                        "controleur" to "claude@serveur-a",
                        "controleur_groupe" to null,
                        "acces" to listOf(linkedMapOf("hote" to "gw.exemple.org", "port" to 8883, "chemin" to "WAN_SANS_VPN", "priorite" to 1)),
                        "attestations" to listOf("android"),
                        "roles" to listOf("tls", "ordres"),
                        "confiance" to confJson,
                        "sceau" to sceau,
                    )
                )
                val env = CanonicalJson.compact(linkedMapOf("corps" to corps, "preuve" to Base64.getEncoder().encodeToString(InvitationCrypto.preuveServeur(cle, corps))))
                return ReponseHttpsBrute(200, env.toByteArray(), srvCert.certificate)
            }

            override fun postPinne(url: String, chemin: String, corpsOctets: ByteArray, caCert: X509Certificate, maxReponseOctets: Int): ReponseHttpsBrute {
                demandesEnvoyees += corpsOctets.copyOf()
                return when (phaseInscrire++) {
                    0 -> throw ReponsePerdueException("perdue")
                    1 -> ReponseHttpsBrute(500, "<html>500 Bad Gateway</html>".toByteArray(), srvCert.certificate)
                    else -> {
                        val tlsLeaf = ProtocoleInscriptionTest.emettreAvecOu(caApp, "telephone-mob-64", "principal", pairs.getValue("telephone-mob-64-tls").public, 30)
                        val ordLeaf = ProtocoleInscriptionTest.emettreAvecOu(caApp, "telephone-mob-64-ordres", "principal", pairs.getValue("telephone-mob-64-ordres").public, 30)
                        val rep = CanonicalJson.compact(
                            linkedMapOf(
                                "machine" to "mob-64",
                                "ca_pem" to CertificateChainValidator.toPem(listOf(caApp.caCert)),
                                "certificats" to linkedMapOf(
                                    "tls" to CertificateChainValidator.toPem(listOf(tlsLeaf)),
                                    "ordres" to CertificateChainValidator.toPem(listOf(ordLeaf)),
                                ),
                                "expire" to tlsLeaf.notAfter.toInstant().toString(),
                            )
                        )
                        ReponseHttpsBrute(200, rep.toByteArray(), srvCert.certificate)
                    }
                }
            }

            override fun postMtls(url: String, chemin: String, corpsOctets: ByteArray, caCert: X509Certificate, identiteClient: ClientIdentity, alternateSigner: Provider?, maxReponseOctets: Int): ReponseHttpsBrute {
                throw SecuriteTlsException("certificat intercepté par portail captif")
            }
        }

        val planif = object : PlanificateurRenouvellement {
            override fun planifier(alias: String, declencherA: Instant) = Unit
            override fun annuler(alias: String) = Unit
        }
        val client = ClientInscription(transport, fournisseur, { null }, planif, clock)
        val ouverte = (client.ouvrir(lien) as ResultatOuverture.Pret).ouverte

        val r1 = client.inscrire(ouverte, "Pixel", {}, {}, maxEssaisPerte = 1)
        assertTrue(r1 is ResultatInscriptionReseau.Refus)
        val r2 = client.inscrire(ouverte, "Pixel", {}, {}, maxEssaisPerte = 1)
        assertTrue("erreur 500 illisible doit conserver la demande : $r2", r2 is ResultatInscriptionReseau.Refus)
        var zoneInscrite: MaZone? = null
        val r3 = client.inscrire(ouverte, "Pixel", {}, { zoneInscrite = it }, maxEssaisPerte = 1)
        assertTrue("le bon serveur doit réussir avec les mêmes octets : $r3", r3 is ResultatInscriptionReseau.Inscrit)
        assertEquals(3, demandesEnvoyees.size)
        assertArrayEquals("la demande après erreur 500 illisible doit garder exactement les mêmes octets", demandesEnvoyees[0], demandesEnvoyees[1])
        assertArrayEquals("la 3e tentative doit garder exactement les mêmes octets", demandesEnvoyees[0], demandesEnvoyees[2])

        // Essai A43 : renouvelerSiNecessaire devant un certificat TLS intercepté rend un refus non définitif.
        val id = ClientIdentity("telephone-mob-64-tls", { cles.getValue("telephone-mob-64-tls").first.private }, { arrayOf(cles.getValue("telephone-mob-64-tls").second) })
        val ren = client.renouvelerSiNecessaire(zoneInscrite!!, id)
        assertTrue("certificat intercepté attendu en Refus", ren is ResultatRenouvellement.Refus)
        assertFalse("A43 : un certificat intercepté au renouvellement ne doit pas être un refus définitif", (ren as ResultatRenouvellement.Refus).estDefinitif)
    }
}
