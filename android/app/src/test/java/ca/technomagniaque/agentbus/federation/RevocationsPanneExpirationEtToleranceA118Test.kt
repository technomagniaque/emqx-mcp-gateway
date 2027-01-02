package ca.technomagniaque.agentbus.federation

import ca.technomagniaque.agentbus.bus.CanonicalJson
import ca.technomagniaque.agentbus.crypto.CertificateChainValidator
import ca.technomagniaque.agentbus.mqtt.BusClient
import ca.technomagniaque.agentbus.mqtt.BusState
import ca.technomagniaque.agentbus.mqtt.InternetAvailability
import ca.technomagniaque.agentbus.tls.TestPki
import ca.technomagniaque.agentbus.bus.TestVectors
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
import java.lang.reflect.Proxy
import java.math.BigInteger
import java.security.KeyPair
import java.security.SecureRandom
import java.security.Signature
import java.security.cert.X509Certificate
import java.time.Clock
import java.time.Instant
import java.time.ZoneOffset
import java.time.temporal.ChronoUnit
import java.util.Base64
import java.util.Date

/**
 * A118 :
 * 1) un appareil révoqué par une liste de panne reste bloqué après redémarrage même quand
 *    le certificat du contrôleur (succession) ou de l'arbitre (acte) expire plus tard ;
 *    un arbitre révoqué reste en revanche écarté ;
 * 2) une entrée mal formée dans `revocations_de_panne`, ou plus de 64 entrées, n'empêche pas
 *    l'application des bonnes listes normales et des bonnes paires de panne du même message.
 */
class RevocationsPanneExpirationEtToleranceA118Test {

    @get:Rule
    val tmp = TemporaryFolder()

    @Suppress("UNCHECKED_CAST")
    private fun obj(v: Any?): Map<String, Any?> = v as Map<String, Any?>

    @Suppress("UNCHECKED_CAST")
    private fun list(v: Any?): List<Any?> = v as List<Any?>

    private fun fauxPublish(topic: String, payload: ByteArray): Mqtt5Publish = Proxy.newProxyInstance(
        Mqtt5Publish::class.java.classLoader,
        arrayOf(Mqtt5Publish::class.java),
    ) { _, m, _ ->
        when (m.name) {
            "getTopic" -> MqttTopic.of(topic)
            "getPayloadAsBytes" -> payload
            else -> null
        }
    } as Mqtt5Publish

    private fun emettreFeuille(
        pki: TestPki,
        cn: String,
        debut: Instant,
        fin: Instant,
        ou: String? = null,
    ): Pair<KeyPair, X509Certificate> {
        val kp = TestPki.ecKeyPair()
        val sujet = if (ou != null) X500Name("CN=$cn, OU=$ou, O=${pki.organisation}") else X500Name("CN=$cn, O=${pki.organisation}")
        val builder = JcaX509v3CertificateBuilder(
            X500Name.getInstance(pki.caCert.subjectX500Principal.encoded),
            BigInteger(64, SecureRandom()),
            Date.from(debut),
            Date.from(fin),
            sujet,
            kp.public,
        )
        builder.addExtension(Extension.basicConstraints, true, BasicConstraints(false))
        builder.addExtension(Extension.extendedKeyUsage, false, ExtendedKeyUsage(KeyPurposeId.id_kp_clientAuth))
        val signer = JcaContentSignerBuilder("SHA256withECDSA").build(pki.caKeys.private)
        return kp to JcaX509CertificateConverter().getCertificate(builder.build(signer))
    }

    private fun signer(kp: KeyPair, prefixe: String, corps: String): String {
        val sig = Signature.getInstance("SHA256withECDSA").run {
            initSign(kp.private)
            update((prefixe + corps).toByteArray(Charsets.UTF_8))
            sign()
        }
        return Base64.getEncoder().encodeToString(sig)
    }

    @Test
    fun listeDePanneResteActiveApresExpirationControleurEtArbitreMaisPasSiArbitreRevoque() {
        val t0 = Instant.now().truncatedTo(ChronoUnit.SECONDS)
        val caHl = TestPki("CA HL", "organisation-a")
        val caApp = TestPki("CA App", "organisation-a")

        // Certificats à vie courte pour contrôleur, arbitre et successeur (expirent à t0 + 2 heures) :
        val controleur = emettreFeuille(caHl, "controleur-zone-a", t0.minusSeconds(30), t0.plusSeconds(2 * 3600))
        val arbitre = emettreFeuille(caHl, "passerelle-arbitre", t0.minusSeconds(30), t0.plusSeconds(2 * 3600))
        val successeur = emettreFeuille(caHl, "souscontroleur-secours-a", t0.minusSeconds(30), t0.plusSeconds(2 * 3600))
        val admin = emettreFeuille(caHl, "admin-organisation-a", t0.minusSeconds(30), t0.plusSeconds(12 * 3600))
        // Appareil encore valide à t0 + 6 heures (et dans la durée de vie 24 h des AC de TestPki) :
        val appareilBloque = emettreFeuille(caApp, "agent-appareil-1", t0.minusSeconds(30), t0.plusSeconds(12 * 3600), ou = "principal")

        val empAppareil = ConfianceLocale.empreinte(appareilBloque.second)
        val empArbitre = ConfianceLocale.empreinte(arbitre.second)

        val corpsSuccession = CanonicalJson.compact(
            linkedMapOf(
                "v" to 1,
                "organisation" to "organisation-a",
                "zone" to "zone-a",
                "version" to 1,
                "emis" to LectureStricteProtocole.ecrireDateUtc(t0),
                "primaire" to linkedMapOf("nom" to "secours-a", "adresse" to "claude@secours-a"),
                "secondaire" to null,
                "panne" to linkedMapOf(
                    "arbitre" to "passerelle-arbitre",
                    "delai" to 120,
                    "duree" to 3600,
                    "pouvoirs" to "limite",
                ),
            ),
        )
        val docSuccession = CanonicalJson.compact(
            linkedMapOf(
                "corps" to corpsSuccession,
                "signatures" to listOf(
                    linkedMapOf(
                        "role" to "autorite",
                        "organisation" to "organisation-a",
                        "cert_pem" to CertificateChainValidator.toPem(listOf(controleur.second)),
                        "sig" to signer(controleur.first, "agentbus-succession-v1\n", corpsSuccession),
                    ),
                ),
                "accords" to emptyList<Any>(),
            ),
        )
        val empSuccession = java.security.MessageDigest.getInstance("SHA-256")
            .digest(corpsSuccession.toByteArray(Charsets.UTF_8))
            .joinToString("") { "%02x".format(it) }

        val corpsActe = CanonicalJson.compact(
            linkedMapOf(
                "v" to 1,
                "organisation" to "organisation-a",
                "zone" to "zone-a",
                "version" to 1,
                "emis" to LectureStricteProtocole.ecrireDateUtc(t0.plusSeconds(60)),
                "succession" to empSuccession,
                "rang" to "primaire",
                "mandat" to 2,
                "debut" to LectureStricteProtocole.ecrireDateUtc(t0.plusSeconds(30)),
                "fin" to LectureStricteProtocole.ecrireDateUtc(t0.plusSeconds(3600)),
            ),
        )
        val docActe = CanonicalJson.compact(
            linkedMapOf(
                "corps" to corpsActe,
                "cert_pem" to CertificateChainValidator.toPem(listOf(arbitre.second)),
                "sig" to signer(arbitre.first, "agentbus-relais-v1\n", corpsActe),
                "succession" to docSuccession,
            ),
        )

        val corpsListe = CanonicalJson.compact(
            linkedMapOf(
                "v" to 1,
                "organisation" to "organisation-a",
                "mandat" to 2,
                "version" to 1,
                "emis" to LectureStricteProtocole.ecrireDateUtc(t0.plusSeconds(120)),
                "revoques" to listOf(empAppareil),
                "groupes" to emptyList<String>(),
                "pour_zone" to "zone-a",
                "documents_gardes" to emptyList<String>(),
            ),
        )
        val docListe = CanonicalJson.compact(
            linkedMapOf(
                "corps" to corpsListe,
                "cert_pem" to CertificateChainValidator.toPem(listOf(successeur.second)),
                "sig" to signer(successeur.first, "agentbus-revocations-v1\n", corpsListe),
            ),
        )

        val baseConf = ConfianceLocale.depuisJson(
            TestPki.confianceJsonPourTest("organisation-a", "zone-a", "claude@serveur-a", "standard", caApp.caCert, caHl.caCert),
        )
        val fichierRev = tmp.newFile("rev-panne-exp.json").apply { delete() }
        val magasin = MagasinRevocations(fichierRev)
        val res = magasin.recevoirLot(emptyList(), baseConf, t0.plusSeconds(180), listOf(PaireRevocationPanne(docActe, docListe)))
        assertEquals("la paire de panne doit être retenue initialement", 1, res.retenues.size)

        // Redémarrage 6 heures plus tard : contrôleur, arbitre et successeur ont tous expiré, mais appareilBloque est encore valide.
        val tApresExp = t0.plusSeconds(6 * 3600)
        val pemAppareil = CertificateChainValidator.toPem(listOf(appareilBloque.second))
        // Sans liste de panne, l'appareil est bien valide à tApresExp :
        baseConf.verifierCertificat(pemAppareil, "organisation-a", tApresExp)
        val magasinRedemarre = MagasinRevocations(fichierRev)
        val confRedemarree = magasinRedemarre.appliquerSur(baseConf, tApresExp)
        val refus = try {
            confRedemarree.verifierCertificat(pemAppareil, "organisation-a", tApresExp)
            null
        } catch (e: ErreurFederationProtocole) {
            e.code
        }
        assertEquals(
            "A118 : l'appareil révoqué pendant la panne doit rester bloqué après expiration du contrôleur et de l'arbitre",
            "certificat_revoque",
            refus,
        )

        // Cas hostile : si l'arbitre lui-même est révoqué par l'admin, la liste de panne ne doit plus compter.
        val corpsRevArbitre = CanonicalJson.compact(
            linkedMapOf(
                "v" to 1,
                "organisation" to "organisation-a",
                "mandat" to 1,
                "version" to 1,
                "emis" to LectureStricteProtocole.ecrireDateUtc(tApresExp.minusSeconds(60)),
                "revoques" to listOf(empArbitre),
                "groupes" to emptyList<String>(),
                "pour_zone" to null,
                "documents_gardes" to emptyList<String>(),
            ),
        )
        val docRevArbitre = CanonicalJson.compact(
            linkedMapOf(
                "corps" to corpsRevArbitre,
                "cert_pem" to CertificateChainValidator.toPem(listOf(admin.second)),
                "sig" to signer(admin.first, "agentbus-revocations-v1\n", corpsRevArbitre),
            ),
        )
        val resArbitreRev = magasinRedemarre.recevoirLot(listOf(docRevArbitre), baseConf, tApresExp)
        resArbitreRev.confiance.verifierCertificat(pemAppareil, "organisation-a", tApresExp)
    }

    @Test
    fun listeDePanneMalFormeeOuPlusDe64NeBloquePasLesBonnesListesDuMessage() {
        val vecteurs = obj(TestVectors.load("vecteurs-enveloppes-v1.json"))
        val confTelAJson = obj(vecteurs["confiances"])["telephone_a"] as String
        val confTelA = ConfianceLocale.depuisJson(confTelAJson)
        val cas23 = list(obj(vecteurs["pannes"])["cas"]).map { obj(it) }.first { it["nom"] == "interim_limite_revoque_un_agent" }
        val textes = list(cas23["textes"]).map { obj(it) }
        val acteDoc = textes.first { it["genre"] == "relais" }["document"] as String
        val listeDoc = textes.first { it["genre"] == "revocations" }["document"] as String
        val fin = LectureStricteProtocole.dateUtcStrict(cas23["fin"], "fin")

        val serveurAPem = obj(obj(vecteurs["identites"])["serveur_a"])["cert_pem"] as String
        val caApp = confTelA.organisations.getValue("organisation-a").ancresAppareils.first()
        val zoneA = MaZone(
            zoneId = "zone-a",
            nomZone = "Zone A",
            organisationId = "organisation-a",
            nomOrganisation = "Org A",
            caPem = CertificateChainValidator.toPem(listOf(caApp)),
            caSha256 = CertificateChainValidator.sha256Certificat(caApp),
            identiteMachine = "mobile-a",
            serveurInscriptionUrl = "https://join.exemple.org:8443",
            groupe = RattachementGroupe("principal", TypeControleur.PRINCIPAL, "claude@serveur-a"),
            criticite = NiveauCriticite.STANDARD,
            acces = listOf(AccesPasserelle("127.0.0.1", 8883)),
            inscritLe = fin.toString(),
            confianceJson = confTelAJson,
        )
        val topicDescente = "federation/v1/descente/OU=principal,CN=${zoneA.cnCertificat}"

        // Cas (a) : 1 bonne paire + 1 élément mal formé dans le même message.
        val fichierA = tmp.newFile("rev-a118-malforme.json").apply { delete() }
        var etatA = BusState()
        val clientA = BusClient(
            ca = caApp,
            identiteMachine = "mobile-a",
            instance = "inst-a",
            listener = { etatA = it },
            candidates = { emptyList() },
            internet = { InternetAvailability.Unavailable("test") },
            zone = zoneA,
            confiance = confTelA,
            magasinRevocations = MagasinRevocations(fichierA),
            clock = Clock.fixed(fin, ZoneOffset.UTC),
        )
        val chargeMalformee = CanonicalJson.compact(
            linkedMapOf(
                "v" to 1,
                "revocations" to emptyList<String>(),
                "revocations_de_panne" to listOf(
                    linkedMapOf("acte" to acteDoc, "liste" to listeDoc),
                    linkedMapOf("champ_inconnu" to "invalide"),
                ),
            ),
        ).toByteArray(Charsets.UTF_8)
        clientA.traiterPublicationPourTest(fauxPublish(topicDescente, chargeMalformee), "organisation-a/passerelle-1")

        val confApresA = MagasinRevocations(fichierA).appliquerSur(confTelA, fin)
        val refusA = try {
            confApresA.verifierCertificat(serveurAPem, "organisation-a", fin)
            null
        } catch (e: ErreurFederationProtocole) {
            e.code
        }
        assertEquals("A118 : une entrée mal formée ne doit pas empêcher la bonne paire de s'appliquer", "certificat_revoque", refusA)
        assertNotNull("l'entrée mal formée doit tout de même être signalée", etatA.lastError)

        // Cas (b) : 65 entrées (> 64) avec la bonne paire en tête.
        val fichierB = tmp.newFile("rev-a118-65.json").apply { delete() }
        var etatB = BusState()
        val clientB = BusClient(
            ca = caApp,
            identiteMachine = "mobile-a",
            instance = "inst-b",
            listener = { etatB = it },
            candidates = { emptyList() },
            internet = { InternetAvailability.Unavailable("test") },
            zone = zoneA,
            confiance = confTelA,
            magasinRevocations = MagasinRevocations(fichierB),
            clock = Clock.fixed(fin, ZoneOffset.UTC),
        )
        val soixanteCinq = buildList {
            add(linkedMapOf("acte" to acteDoc, "liste" to listeDoc))
            repeat(64) { i -> add(linkedMapOf("acte" to "mauvais-$i", "liste" to "mauvais-$i")) }
        }
        val charge65 = CanonicalJson.compact(
            linkedMapOf(
                "v" to 1,
                "revocations" to emptyList<String>(),
                "revocations_de_panne" to soixanteCinq,
            ),
        ).toByteArray(Charsets.UTF_8)
        clientB.traiterPublicationPourTest(fauxPublish(topicDescente, charge65), "organisation-a/passerelle-1")

        val confApresB = MagasinRevocations(fichierB).appliquerSur(confTelA, fin)
        val refusB = try {
            confApresB.verifierCertificat(serveurAPem, "organisation-a", fin)
            null
        } catch (e: ErreurFederationProtocole) {
            e.code
        }
        assertEquals("A118 : plus de 64 entrées ne doivent pas empêcher les bonnes listes de s'appliquer", "certificat_revoque", refusB)
        assertTrue("l'excédent doit être signalé : ${etatB.lastError}", etatB.lastError != null)
    }
}
