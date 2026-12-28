package ca.technomagniaque.agentbus.provisionnement

import ca.technomagniaque.agentbus.bus.CanonicalJson
import ca.technomagniaque.agentbus.crypto.CertificateChainValidator
import ca.technomagniaque.agentbus.crypto.KeyAliases
import ca.technomagniaque.agentbus.crypto.NiveauMaterielCle
import ca.technomagniaque.agentbus.crypto.Pkcs10CsrBuilder
import ca.technomagniaque.agentbus.federation.AccesPasserelle
import ca.technomagniaque.agentbus.federation.EnveloppeMessage
import ca.technomagniaque.agentbus.federation.MaZone
import ca.technomagniaque.agentbus.federation.NiveauCriticite
import ca.technomagniaque.agentbus.federation.RattachementGroupe
import ca.technomagniaque.agentbus.federation.TypeControleur
import ca.technomagniaque.agentbus.mqtt.BusClient
import ca.technomagniaque.agentbus.mqtt.InternetAvailability
import ca.technomagniaque.agentbus.tls.ClientIdentity
import ca.technomagniaque.agentbus.tls.TestPki
import com.hivemq.client.mqtt.MqttClientState
import com.hivemq.client.mqtt.mqtt5.Mqtt5AsyncClient
import com.hivemq.client.mqtt.mqtt5.message.publish.Mqtt5PublishBuilder
import com.hivemq.client.mqtt.mqtt5.message.publish.Mqtt5PublishResult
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
import org.junit.Assert.assertTrue
import org.junit.Test
import java.lang.reflect.Proxy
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
import java.util.concurrent.CompletableFuture

/**
 * Point 1 :
 * - sujets MQTT du téléphone (`montee`, `descente`, `presence`) avec `OU=<groupe>,CN=telephone-<machine>` ;
 * - CN seul conservé partout ailleurs ;
 * - réponse HTTP 500 `erreur_interne` à l'inscription = réessayer plus tard, code non brûlé.
 */
class SujetsMqttEtErreur500Point1Test {

    private fun emettreFeuille(pki: TestPki, cn: String, ou: String): X509Certificate {
        val kp = TestPki.ecKeyPair()
        val now = System.currentTimeMillis()
        val builder = JcaX509v3CertificateBuilder(
            X500Name.getInstance(pki.caCert.subjectX500Principal.encoded),
            BigInteger(64, SecureRandom()),
            Date(now - 60_000),
            Date(now + 86_400_000L),
            X500Name("CN=$cn, OU=$ou"),
            kp.public,
        )
        builder.addExtension(Extension.basicConstraints, true, BasicConstraints(false))
        builder.addExtension(Extension.extendedKeyUsage, false, ExtendedKeyUsage(KeyPurposeId.id_kp_clientAuth))
        val signer = JcaContentSignerBuilder("SHA256withECDSA").build(pki.caKeys.private)
        return JcaX509CertificateConverter().getCertificate(builder.build(signer))
    }

    private fun creerZone(groupeId: String, ctrlGroupe: String? = null): Triple<MaZone, TestPki, TestPki> {
        val caApp = TestPki("CA App", "organisation-a")
        val caHl = TestPki("CA HL", "organisation-a")
        val zone = MaZone(
            zoneId = "zone-a",
            nomZone = "Zone A",
            organisationId = "organisation-a",
            nomOrganisation = "Org A",
            caPem = CertificateChainValidator.toPem(listOf(caApp.caCert)),
            caSha256 = CertificateChainValidator.sha256Certificat(caApp.caCert),
            identiteMachine = "mob-1",
            serveurInscriptionUrl = "https://join.exemple.org:8443",
            groupe = RattachementGroupe(
                groupeId = groupeId,
                typeControleur = if (ctrlGroupe == null) TypeControleur.PRINCIPAL else TypeControleur.SOUS_CONTROLEUR,
                controleurAdresse = ctrlGroupe ?: "claude@serveur-a",
            ),
            criticite = NiveauCriticite.STANDARD,
            acces = listOf(AccesPasserelle("gw.exemple.org", 8883)),
            inscritLe = "2026-12-28T00:00:00Z",
            confianceJson = TestPki.confianceJsonPourTest(
                organisation = "organisation-a",
                zone = "zone-a",
                controleur = "claude@serveur-a",
                criticite = "standard",
                caAppareils = caApp.caCert,
                caHorsLigne = caHl.caCert,
            ),
            controleurGroupe = ctrlGroupe,
        )
        return Triple(zone, caApp, caHl)
    }

    @Test
    fun sujetsMqttTelephonePortentOuEtCnPartoutAilleursLeCnSeul() {
        val (zone, caApp, _) = creerZone(groupeId = "serveur-g", ctrlGroupe = "souscontroleur@serveur-g")
        val kpTel = TestPki.ecKeyPair()
        val nowMs = System.currentTimeMillis()
        val certTel = JcaX509CertificateConverter().getCertificate(
            JcaX509v3CertificateBuilder(
                X500Name.getInstance(caApp.caCert.subjectX500Principal.encoded),
                BigInteger(64, SecureRandom()),
                Date(nowMs - 60_000),
                Date(nowMs + 86_400_000L),
                X500Name("CN=${zone.cnCertificat}, OU=serveur-g"),
                kpTel.public,
            ).apply {
                addExtension(Extension.basicConstraints, true, BasicConstraints(false))
                addExtension(Extension.extendedKeyUsage, false, ExtendedKeyUsage(KeyPurposeId.id_kp_clientAuth))
            }.build(JcaContentSignerBuilder("SHA256withECDSA").build(caApp.caKeys.private)),
        )

        val publications = mutableListOf<Pair<String, ByteArray>>()
        val fakeResult = Proxy.newProxyInstance(
            Mqtt5PublishResult::class.java.classLoader,
            arrayOf(Mqtt5PublishResult::class.java),
        ) { _, m, _ -> if (m.name == "getError") java.util.Optional.empty<Throwable>() else null } as Mqtt5PublishResult

        var curTopic = ""
        var curPayload = ByteArray(0)
        val fakeSend = Proxy.newProxyInstance(
            Mqtt5PublishBuilder.Send.Complete::class.java.classLoader,
            arrayOf(Mqtt5PublishBuilder.Send.Complete::class.java),
        ) { proxy, m, args ->
            when (m.name) {
                "topic" -> { curTopic = args!![0].toString(); proxy }
                "payload" -> { curPayload = (args!![0] as ByteArray).copyOf(); proxy }
                "retain", "qos", "messageExpiryInterval" -> proxy
                "send" -> {
                    publications += curTopic to curPayload.copyOf()
                    CompletableFuture.completedFuture(fakeResult)
                }
                else -> proxy
            }
        } as Mqtt5PublishBuilder.Send.Complete<*>

        val fakeClient = Proxy.newProxyInstance(
            Mqtt5AsyncClient::class.java.classLoader,
            arrayOf(Mqtt5AsyncClient::class.java),
        ) { _, m, _ ->
            when (m.name) {
                "publishWith" -> fakeSend
                "getState" -> MqttClientState.CONNECTED
                "disconnect" -> CompletableFuture.completedFuture(null)
                else -> null
            }
        } as Mqtt5AsyncClient

        var etatBus = ca.technomagniaque.agentbus.mqtt.BusState()
        val client = BusClient(
            ca = zone.caCertificate(),
            identiteMachine = zone.identiteMachine,
            instance = "inst1",
            listener = { etatBus = it },
            candidates = { emptyList() },
            internet = { InternetAvailability.Unavailable("test") },
            zone = zone,
            signataireTls = {
                certTel to Signature.getInstance("SHA256withECDSA").apply { initSign(kpTel.private) }
            },
        )
        client.attacherClientPourTest(fakeClient)

        val attenduNomMqtt = "OU=serveur-g,CN=${zone.cnCertificat}"
        client.publishPresence("en ligne")
        assertEquals("federation/v1/presence/$attenduNomMqtt", publications.last().first)
        assertArrayEquals("1 pris".toByteArray(), publications.last().second)

        assertTrue(client.send("agent@srv", "bonjour"))
        assertEquals("federation/v1/montee/$attenduNomMqtt", publications.last().first)

        // Vérifie que l'enveloppe déposée et les autres identifiants gardent le CN seul
        val verifDepot = EnveloppeMessage.verifierDepot(
            brut = String(publications.last().second, Charsets.UTF_8),
            confiance = zone.confianceLocale(),
            zone = zone.zoneId,
            maintenant = Instant.now(),
            telephone = "${zone.organisationId}/${zone.cnCertificat}",
        )
        assertEquals("agent@${zone.identiteMachine}/inst1", verifDepot.message.de.toString())
        assertEquals("${zone.cnCertificat}-inst1", zone.clientIdMqtt("inst1"))
        // La souscription descente utilise aussi OU=<groupe>,CN=telephone-<machine> (vérifiable par l'acceptation d'un avis sur ce sujet)
        val avisJson = """{"v":1,"avis":{"id":"msg-refus-1","code":"rejeu","raison":"ok"}}""".toByteArray()
        val fauxMsg = Proxy.newProxyInstance(
            com.hivemq.client.mqtt.mqtt5.message.publish.Mqtt5Publish::class.java.classLoader,
            arrayOf(com.hivemq.client.mqtt.mqtt5.message.publish.Mqtt5Publish::class.java),
        ) { _, method, _ ->
            when (method.name) {
                "getTopic" -> com.hivemq.client.mqtt.datatypes.MqttTopic.of("federation/v1/descente/$attenduNomMqtt")
                "getPayloadAsBytes" -> avisJson
                else -> null
            }
        } as com.hivemq.client.mqtt.mqtt5.message.publish.Mqtt5Publish
        client.enregistrerMessageEnvoyePourTest("msg-refus-1")
        client.traiterPublicationPourTest(fauxMsg, "organisation-a/passerelle-gw1")
        assertEquals("msg-refus-1", etatBus.dernierAvisRefus?.id)
    }

    @Test
    fun reponse500ErreurInterneInscriptionConserveCodeEtDemandeSansBrulerInvitation() {
        val exp = ErreursInscription.expliquer("erreur_interne")
        assertTrue(exp.conserverClesEtReessayer)
        assertTrue(
            "le message d'erreur_interne doit indiquer que le code n'est pas brûlé et qu'il faut réessayer plus tard : ${exp.texteComplet}",
            exp.texteComplet.contains("n'est pas brûlé", ignoreCase = true) &&
                exp.texteComplet.contains("réessay", ignoreCase = true),
        )

        val now = Instant.now().truncatedTo(ChronoUnit.SECONDS)
        val caApp = TestPki("CA App", "organisation-a")
        val caHl = TestPki("CA HL", "organisation-a")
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

        val demandes = mutableListOf<ByteArray>()
        var appelsOuvrir = 0
        var appelsInscrire = 0
        val transport = object : TransportHttpsInscription {
            override fun postOuverture(url: String, chemin: String, corpsOctets: ByteArray, maxReponseOctets: Int): ReponseHttpsBrute {
                appelsOuvrir++
                if (appelsOuvrir == 1) {
                    return ReponseHttpsBrute(
                        500,
                        """{"erreur":"erreur_interne","message":"le service n'est pas prêt ; réessayer plus tard"}""".toByteArray(),
                        srvCert.certificate,
                    )
                }
                val req = CanonicalJson.parseStrictObject(String(corpsOctets))
                val (confJson, sceau) = TestPki.confianceScelleePourTest(
                    code, "organisation-a", "zone-a", "claude@serveur-a", "standard", caApp.caCert, caHl.caCert,
                )
                val corps = CanonicalJson.compact(
                    linkedMapOf(
                        "id" to "ABCD",
                        "nonce" to req["nonce"],
                        "defi" to Base64.getEncoder().encodeToString(ByteArray(32) { 9 }),
                        "expire" to now.plus(Duration.ofHours(1)).toString(),
                        "type" to "telephone",
                        "machine" to "mob-500",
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
                    ),
                )
                val env = CanonicalJson.compact(
                    linkedMapOf(
                        "corps" to corps,
                        "preuve" to Base64.getEncoder().encodeToString(InvitationCrypto.preuveServeur(cle, corps)),
                    ),
                )
                return ReponseHttpsBrute(200, env.toByteArray(), srvCert.certificate)
            }

            override fun postPinne(url: String, chemin: String, corpsOctets: ByteArray, caCert: X509Certificate, maxReponseOctets: Int): ReponseHttpsBrute {
                demandes += corpsOctets.copyOf()
                appelsInscrire++
                if (appelsInscrire == 1) {
                    return ReponseHttpsBrute(
                        500,
                        """{"erreur":"erreur_interne","message":"le service n'est pas prêt ; réessayer plus tard"}""".toByteArray(),
                        srvCert.certificate,
                    )
                }
                val certTls = emettreFeuille(caApp, "telephone-mob-500", "principal")
                val certOrdres = emettreFeuille(caApp, "telephone-mob-500-ordres", "principal")
                // Remplace la clé publique par celle du fournisseur pour la validation locale
                val rep = CanonicalJson.compact(
                    linkedMapOf(
                        "machine" to "mob-500",
                        "ca_pem" to CertificateChainValidator.toPem(listOf(caApp.caCert)),
                        "certificats" to linkedMapOf(
                            "tls" to CertificateChainValidator.toPem(listOf(signerAvecCle(caApp, "telephone-mob-500", "principal", pairs.getValue(KeyAliases.tlsAlias("mob-500")).public))),
                            "ordres" to CertificateChainValidator.toPem(listOf(signerAvecCle(caApp, "telephone-mob-500-ordres", "principal", pairs.getValue(KeyAliases.ordresAlias("mob-500")).public))),
                        ),
                        "expire" to now.plus(Duration.ofDays(90)).toString(),
                    ),
                )
                assertTrue(certTls.subjectX500Principal != certOrdres.subjectX500Principal)
                return ReponseHttpsBrute(200, rep.toByteArray(), srvCert.certificate)
            }

            override fun postMtls(
                url: String,
                chemin: String,
                corpsOctets: ByteArray,
                caCert: X509Certificate,
                identiteClient: ClientIdentity,
                alternateSigner: Provider?,
                maxReponseOctets: Int,
            ): ReponseHttpsBrute = throw UnsupportedOperationException()
        }

        val planif = object : PlanificateurRenouvellement {
            override fun planifier(alias: String, declencherA: Instant) = Unit
            override fun annuler(alias: String) = Unit
        }
        val client = ClientInscription(
            transport = transport,
            fournisseurClesParMachine = fournisseur,
            fournisseurAttestationParMachine = { null },
            planificateur = planif,
            clock = Clock.fixed(now, ZoneOffset.UTC),
        )
        val ctrl = ControleurInvitation(client)

        // 1) HTTP 500 sur /ouvrir -> refus explicite code non brûlé, puis même saisie passe en 200
        val ouv1 = ctrl.ouvrirSaisieManuelle("join.exemple.org:8443", code)
        assertTrue(ouv1 is ResultatOuvertureControleur.Refusee)
        assertEquals("erreur_interne", (ouv1 as ResultatOuvertureControleur.Refusee).explication.code)

        val ouv2 = ctrl.ouvrirSaisieManuelle("join.exemple.org:8443", code)
        assertTrue(ouv2 is ResultatOuvertureControleur.ApercuPret)

        // 2) HTTP 500 sur /inscrire -> code/invitation gardés, 2e appui renvoie exactement les mêmes octets et inscrit
        val rej1 = ctrl.confirmerRejoindre("Pixel", {}, {})
        assertTrue(rej1 is ResultatRejoindreControleur.Echec)
        assertEquals("erreur_interne", (rej1 as ResultatRejoindreControleur.Echec).explication.code)
        assertTrue("l'invitation doit rester prête après 500 erreur_interne", ctrl.aInvitationEnAttente())

        val rej2 = ctrl.confirmerRejoindre("Pixel", {}, {})
        assertTrue("2e tentative après 500 doit réussir : $rej2", rej2 is ResultatRejoindreControleur.Inscrit)
        assertEquals(2, demandes.size)
        assertArrayEquals("même demande exactement renvoyée après 500 erreur_interne", demandes[0], demandes[1])
    }

    private fun signerAvecCle(pki: TestPki, cn: String, ou: String, pub: PublicKey): X509Certificate {
        val now = System.currentTimeMillis()
        val builder = JcaX509v3CertificateBuilder(
            X500Name.getInstance(pki.caCert.subjectX500Principal.encoded),
            BigInteger(64, SecureRandom()),
            Date(now - 60_000),
            Date(now + 90 * 86_400_000L),
            X500Name("CN=$cn, OU=$ou"),
            pub,
        )
        builder.addExtension(Extension.basicConstraints, true, BasicConstraints(false))
        builder.addExtension(Extension.extendedKeyUsage, false, ExtendedKeyUsage(KeyPurposeId.id_kp_clientAuth))
        val signer = JcaContentSignerBuilder("SHA256withECDSA").build(pki.caKeys.private)
        return JcaX509CertificateConverter().getCertificate(builder.build(signer))
    }
}
