package ca.technomagniaque.agentbus.federation

import ca.technomagniaque.agentbus.bus.BusProtocol
import ca.technomagniaque.agentbus.bus.CanonicalJson
import ca.technomagniaque.agentbus.bus.TestVectors
import ca.technomagniaque.agentbus.bus.TestVectors.list
import ca.technomagniaque.agentbus.bus.TestVectors.obj
import ca.technomagniaque.agentbus.crypto.CertificateChainValidator
import ca.technomagniaque.agentbus.crypto.KeyAliases
import ca.technomagniaque.agentbus.crypto.NiveauMaterielCle
import ca.technomagniaque.agentbus.mqtt.BusClient
import ca.technomagniaque.agentbus.mqtt.BusState
import ca.technomagniaque.agentbus.mqtt.Endpoint
import ca.technomagniaque.agentbus.mqtt.InternetAvailability
import ca.technomagniaque.agentbus.provisionnement.ClientInscription
import ca.technomagniaque.agentbus.provisionnement.FournisseurClesInscription
import ca.technomagniaque.agentbus.provisionnement.LienInvitation
import ca.technomagniaque.agentbus.provisionnement.PlanificateurRenouvellement
import ca.technomagniaque.agentbus.provisionnement.ReponseHttpsBrute
import ca.technomagniaque.agentbus.provisionnement.ResultatOuverture
import ca.technomagniaque.agentbus.provisionnement.ResultatRenouvellement
import ca.technomagniaque.agentbus.provisionnement.TransportHttpsInscription
import ca.technomagniaque.agentbus.tls.ClientIdentity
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
import java.lang.reflect.Proxy
import java.math.BigInteger
import java.security.KeyPair
import java.security.PrivateKey
import java.security.PublicKey
import java.security.Signature
import java.security.cert.X509Certificate
import java.time.Clock
import java.time.Duration
import java.time.Instant
import java.time.ZoneOffset
import java.time.temporal.ChronoUnit
import java.util.Base64
import java.util.Date
import java.util.concurrent.atomic.AtomicInteger

class RevocationsPartoutEtPannesA87A90Test {

    @get:Rule
    val tmp = TemporaryFolder()

    private fun issueCert(
        pki: TestPki,
        cn: String,
        ou: String? = null,
        pub: PublicKey? = null,
        debut: Instant = Instant.now().minusSeconds(60),
        fin: Instant = Instant.now().plusSeconds(86_400),
    ): Pair<X509Certificate, KeyPair> {
        val kp = TestPki.ecKeyPair()
        val subject = if (ou != null) {
            X500Name("CN=$cn, OU=$ou, O=${pki.organisation}")
        } else {
            X500Name("CN=$cn, O=${pki.organisation}")
        }
        val builder = JcaX509v3CertificateBuilder(
            X500Name.getInstance(pki.caCert.subjectX500Principal.encoded),
            BigInteger(64, java.security.SecureRandom()),
            Date.from(debut),
            Date.from(fin),
            subject,
            pub ?: kp.public,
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

    private fun fauxPublish(topicStr: String, payloadBytes: ByteArray): Mqtt5Publish =
        Proxy.newProxyInstance(
            Mqtt5Publish::class.java.classLoader,
            arrayOf(Mqtt5Publish::class.java),
        ) { _, method, _ ->
            when (method.name) {
                "getTopic" -> MqttTopic.of(topicStr)
                "getPayloadAsBytes" -> payloadBytes
                else -> null
            }
        } as Mqtt5Publish

    @Test
    fun a87_autoritesAppareilsVidesOuRevoquees_refusSansRepliSurCaInscription() {
        val now = Instant.now().truncatedTo(ChronoUnit.SECONDS)
        val caHl = TestPki("CA HL", "organisation-a")
        val caApp = TestPki("CA App", "organisation-a")
        val admin = issueCert(caHl, "admin-organisation-a", debut = now.minusSeconds(600), fin = now.plusSeconds(86_400))

        val zone = MaZone(
            zoneId = "zone-a",
            nomZone = "Zone A",
            organisationId = "organisation-a",
            nomOrganisation = "Org A",
            caPem = CertificateChainValidator.toPem(listOf(caApp.caCert)),
            caSha256 = CertificateChainValidator.sha256Certificat(caApp.caCert),
            identiteMachine = "mob-a87",
            serveurInscriptionUrl = "https://join.exemple.org:8443",
            groupe = RattachementGroupe("principal", TypeControleur.PRINCIPAL, "claude@serveur-a"),
            criticite = NiveauCriticite.STANDARD,
            acces = listOf(AccesPasserelle("127.0.0.1", 8883)),
            inscritLe = now.toString(),
            confianceJson = TestPki.confianceJsonPourTest(
                organisation = "organisation-a",
                zone = "zone-a",
                controleur = "claude@serveur-a",
                criticite = "standard",
                caAppareils = caApp.caCert,
                caHorsLigne = caHl.caCert,
            ),
        )

        // 1) Révoquer l'unique AC d'appareils via une liste signée stockée sur disque
        val fichierRev = tmp.newFile("rev-a87.json").apply { delete() }
        val magasin = MagasinRevocations(fichierRev)
        val revCaApp = signerRevocation(
            corpsObj = linkedMapOf(
                "v" to 1,
                "organisation" to "organisation-a",
                "mandat" to 1,
                "version" to 10,
                "emis" to LectureStricteProtocole.ecrireDateUtc(now),
                "revoques" to listOf(CertificateChainValidator.sha256Certificat(caApp.caCert)),
                "groupes" to emptyList<String>(),
                "pour_zone" to null,
                "documents_gardes" to emptyList<String>(),
            ),
            cert = admin.first,
            cle = admin.second.private,
        )
        val confAJour = magasin.recevoir(revCaApp, zone.confianceLocale(), now)

        // Une liste d'autorités vide après filtrage des révocations doit rester vide :
        // aucun repli sur caCertificate().
        assertTrue(
            "autoritesAppareils ne doit jamais retomber sur caCertificate() quand toutes les AC appareils sont révoquées",
            zone.autoritesAppareils(confAJour).isEmpty(),
        )

        // 2) Renouvellement avec toutes les autorités d'appareils révoquées (via liste signée confAJour,
        // et via certificats_revoques) : doit refuser sans aucun appel réseau ni repli sur caCertificate().
        val confRevoqueeJson = CanonicalJson.compact(
            linkedMapOf(
                "v" to 1,
                "organisations" to linkedMapOf(
                    "organisation-a" to linkedMapOf(
                        "ac_pem" to CertificateChainValidator.toPem(listOf(caHl.caCert)),
                        "ac_appareils_pem" to CertificateChainValidator.toPem(listOf(caApp.caCert)),
                        "revoquee" to false,
                    ),
                ),
                "zones" to linkedMapOf(
                    "zone-a" to linkedMapOf(
                        "organisations" to listOf("organisation-a"),
                        "criticite" to "standard",
                        "controleurs" to linkedMapOf("organisation-a" to "claude@serveur-a"),
                    ),
                ),
                "certificats_revoques" to listOf(CertificateChainValidator.sha256Certificat(caApp.caCert)),
            ),
        )
        val zoneRevoquee = zone.copy(confianceJson = confRevoqueeJson)
        val kpTls = TestPki.ecKeyPair()
        val kpOrdres = TestPki.ecKeyPair()
        val aliasTls = KeyAliases.tlsAlias(zone.identiteMachine)
        val aliasOrdres = KeyAliases.ordresAlias(zone.identiteMachine, 1)
        val cTls = issueCert(caApp, KeyAliases.cnTls(zone.identiteMachine), "principal", kpTls.public, now.minus(Duration.ofDays(80)), now.plus(Duration.ofDays(10))).first
        val cOrdres = issueCert(caApp, KeyAliases.cnOrdres(zone.identiteMachine), "principal", kpOrdres.public, now.minus(Duration.ofDays(80)), now.plus(Duration.ofDays(10))).first
        val paires = mapOf(aliasTls to kpTls, aliasOrdres to kpOrdres)
        val chaines = mutableMapOf(aliasTls to arrayOf(cTls, caApp.caCert), aliasOrdres to arrayOf(cOrdres, caApp.caCert))
        val fournisseur = object : FournisseurClesInscription {
            override val identiteMachine = zone.identiteMachine
            override fun existe(alias: String) = alias in paires
            override fun estInvalidee(alias: String) = false
            override fun estCertifieeEnService(alias: String) = alias in chaines
            override fun assurerCleMaterielle(alias: String, defi: ByteArray) = NiveauMaterielCle.STRONGBOX
            override fun niveauMateriel(alias: String) = NiveauMaterielCle.STRONGBOX
            override fun construireCsrPem(alias: String) = ""
            override fun clePublique(alias: String) = paires.getValue(alias).public
            override fun importerChaine(alias: String, chaine: Array<X509Certificate>) { chaines[alias] = chaine }
            override fun certificatActuel(alias: String) = chaines[alias]?.firstOrNull()
        }
        val appelsReseau = AtomicInteger(0)
        val transport = object : TransportHttpsInscription {
            override fun postOuverture(url: String, chemin: String, corpsOctets: ByteArray, maxReponseOctets: Int) = error("inutile")
            override fun postPinne(url: String, chemin: String, corpsOctets: ByteArray, caCert: X509Certificate, maxReponseOctets: Int) = error("inutile")
            override fun postMtls(
                url: String, chemin: String, corpsOctets: ByteArray, caCert: X509Certificate,
                identiteClient: ClientIdentity, alternateSigner: java.security.Provider?, maxReponseOctets: Int,
            ): ReponseHttpsBrute {
                appelsReseau.incrementAndGet()
                val fin = now.plus(Duration.ofDays(90))
                val nt = issueCert(caApp, KeyAliases.cnTls(zone.identiteMachine), "principal", kpTls.public, now.minusSeconds(60), fin).first
                val no = issueCert(caApp, KeyAliases.cnOrdres(zone.identiteMachine), "principal", kpOrdres.public, now.minusSeconds(60), fin).first
                val body = CanonicalJson.compact(
                    linkedMapOf(
                        "machine" to zone.identiteMachine,
                        "ca_pem" to CertificateChainValidator.toPem(listOf(caApp.caCert)),
                        "certificats" to linkedMapOf(
                            "tls" to CertificateChainValidator.toPem(listOf(nt)),
                            "ordres" to CertificateChainValidator.toPem(listOf(no)),
                        ),
                        "expire" to LectureStricteProtocole.ecrireDateUtc(fin),
                    ),
                ).toByteArray(Charsets.UTF_8)
                return ReponseHttpsBrute(200, body, caApp.server("join.exemple.org").certificate)
            }
        }
        val client = ClientInscription(
            transport = transport,
            fournisseurClesParMachine = { fournisseur },
            fournisseurAttestationParMachine = { null },
            planificateur = object : PlanificateurRenouvellement {
                override fun planifier(alias: String, declencherA: Instant) {}
                override fun annuler(alias: String) {}
            },
            clock = Clock.fixed(now, ZoneOffset.UTC),
        )
        val res = client.renouvelerSiNecessaire(
            zoneRevoquee,
            ClientIdentity(aliasTls, { kpTls.private }, { chaines.getValue(aliasTls) }),
            zoneRevoquee.confianceLocale(),
        )
        assertTrue("liste d'autorités révoquée = refus attendu, reçu : $res", res is ResultatRenouvellement.Refus)
        assertEquals("aucune requête mTLS ne doit partir si aucune autorité d'appareils n'est active", 0, appelsReseau.get())

        val resListeSignee = client.renouvelerSiNecessaire(
            zone,
            ClientIdentity(aliasTls, { kpTls.private }, { chaines.getValue(aliasTls) }),
            confianceActive = confAJour,
        )
        assertTrue(
            "AC révoquée par liste signée transmise au renouvellement = refus attendu, reçu : $resListeSignee",
            resListeSignee is ResultatRenouvellement.Refus,
        )
        assertEquals("aucune requête mTLS ne doit partir avec une AC révoquée par liste signée", 0, appelsReseau.get())
        assertFalse(
            "NetworkEndpoints doit refuser un certificat dont l'AC est révoquée par liste signée",
            ca.technomagniaque.agentbus.mqtt.NetworkEndpoints.certificatEmisParAutoriteZone(cTls, zone, confAJour),
        )
    }

    @Test
    fun a90_revocationsDePanneRecueParBusClient_revoqueAppareilEtSurvieAuRedemarrage() {
        val vecteurs = obj(TestVectors.load("vecteurs-enveloppes-v1.json"))
        val confTelAJson = obj(vecteurs["confiances"])["telephone_a"] as String
        val confTelA = ConfianceLocale.depuisJson(confTelAJson)
        val cas23 = list(obj(vecteurs["pannes"])["cas"]).map { obj(it) }.first { it["nom"] == "interim_limite_revoque_un_agent" }
        val textes = list(cas23["textes"]).map { obj(it) }
        val acteDoc = textes.first { it["genre"] == "relais" }["document"] as String
        val listeDoc = textes.first { it["genre"] == "revocations" }["document"] as String
        val fin = LectureStricteProtocole.dateUtcStrict(cas23["fin"], "fin")

        val serveurA = obj(obj(vecteurs["identites"])["serveur_a"])
        val serveurAPem = serveurA["cert_pem"] as String

        val fichierRev = tmp.newFile("rev-panne-bus.json").apply { delete() }
        val clock = Clock.fixed(fin, ZoneOffset.UTC)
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

        var etat = BusState()
        val client1 = BusClient(
            ca = caApp,
            identiteMachine = "mobile-a",
            instance = "inst1",
            listener = { etat = it },
            candidates = { emptyList() },
            internet = { InternetAvailability.Unavailable("test") },
            zone = zoneA,
            confiance = confTelA,
            magasinRevocations = MagasinRevocations(fichierRev),
            clock = clock,
        )

        val charge = CanonicalJson.compact(
            linkedMapOf(
                "v" to 1,
                "revocations" to emptyList<String>(),
                "revocations_de_panne" to listOf(
                    linkedMapOf("acte" to acteDoc, "liste" to listeDoc),
                ),
            ),
        ).toByteArray(Charsets.UTF_8)

        val topicDescente = "federation/v1/descente/OU=principal,CN=${zoneA.cnCertificat}"
        client1.traiterPublicationPourTest(fauxPublish(topicDescente, charge), "organisation-a/passerelle-1")

        // Après redémarrage, un second BusClient / MagasinRevocations charge le fichier persisté
        val magasinRedemarre = MagasinRevocations(fichierRev)
        val confRedemarree = magasinRedemarre.appliquerSur(confTelA, fin)
        val refus = try {
            confRedemarree.verifierCertificat(serveurAPem, "organisation-a", fin)
            null
        } catch (e: ErreurFederationProtocole) {
            e.code
        }
        assertEquals(
            "la liste de panne reçue avec son acte doit révoquer serveur_a et survivre au redémarrage (lastError=${etat.lastError})",
            "certificat_revoque",
            refus,
        )

        // Le contrôleur principal et les administrateurs ne sont jamais révocables par une liste de panne.
        val controleurAPem = obj(obj(vecteurs["identites"])["controleur_a"])["cert_pem"] as String
        confRedemarree.verifierCertificat(controleurAPem, "organisation-a", fin)

        // Une liste de panne accompagnée d'un acte d'une autre passerelle ou non prévu est écartée sans révoquer serveur_a.
        val casAutreGw = list(obj(vecteurs["pannes"])["cas"]).map { obj(it) }.first { it["nom"] == "acte_d_une_autre_passerelle" }
        val acteAutreGw = list(casAutreGw["textes"]).map { obj(it) }.first { it["genre"] == "relais" }["document"] as String
        val (_, ecarteesAutreGw) = RelaisPanne.appliquer(confTelA, listOf(PaireRevocationPanne(acteAutreGw, listeDoc)), fin)
        assertEquals("un acte d'une autre passerelle doit être écarté", 1, ecarteesAutreGw.size)

        val casNonPrevu = list(obj(vecteurs["pannes"])["cas"]).map { obj(it) }.first { it["nom"] == "acte_non_prevu" }
        val acteNonPrevu = list(casNonPrevu["textes"]).map { obj(it) }.first { it["genre"] == "relais" }["document"] as String
        val (_, ecarteesNonPrevu) = RelaisPanne.appliquer(confTelA, listOf(PaireRevocationPanne(acteNonPrevu, listeDoc)), fin)
        assertEquals("un acte sans relais prévu doit être écarté", 1, ecarteesNonPrevu.size)
    }
}
