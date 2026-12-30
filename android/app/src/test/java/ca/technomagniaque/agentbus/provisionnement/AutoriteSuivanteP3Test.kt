package ca.technomagniaque.agentbus.provisionnement

import ca.technomagniaque.agentbus.crypto.CertificateChainValidator
import ca.technomagniaque.agentbus.crypto.KeyAliases
import ca.technomagniaque.agentbus.crypto.NiveauMaterielCle
import ca.technomagniaque.agentbus.federation.AccesPasserelle
import ca.technomagniaque.agentbus.federation.MaZone
import ca.technomagniaque.agentbus.federation.NiveauCriticite
import ca.technomagniaque.agentbus.federation.RattachementGroupe
import ca.technomagniaque.agentbus.federation.TypeControleur
import ca.technomagniaque.agentbus.mqtt.BusClient
import ca.technomagniaque.agentbus.mqtt.BusState
import ca.technomagniaque.agentbus.mqtt.Endpoint
import ca.technomagniaque.agentbus.mqtt.HostResolver
import ca.technomagniaque.agentbus.mqtt.InternetAccess
import ca.technomagniaque.agentbus.mqtt.InternetAvailability
import ca.technomagniaque.agentbus.mqtt.NetworkEndpoints
import ca.technomagniaque.agentbus.tls.ClientIdentity
import ca.technomagniaque.agentbus.tls.ClientIdentityKeyManager
import ca.technomagniaque.agentbus.tls.FakeStrongBox
import ca.technomagniaque.agentbus.tls.FakeTlsBroker
import ca.technomagniaque.agentbus.tls.PostQuantumTls
import ca.technomagniaque.agentbus.tls.TestPki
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
import java.net.InetAddress
import java.security.KeyPair
import java.security.PublicKey
import java.security.SecureRandom
import java.security.Signature
import java.security.cert.X509Certificate
import java.time.Clock
import java.time.Duration
import java.time.Instant
import java.time.ZoneOffset
import java.time.temporal.ChronoUnit
import java.util.Date
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit

/**
 * P3 (A62) : support de toutes les autorités d'appareils (`ac_appareils_pem`) :
 * - renouvellement émis par la seconde autorité présente dans `confiance` : accepté et utilisable en mTLS ;
 * - renouvellement émis par une troisième autorité absente de `confiance` : refusé, anciens certificats gardés.
 */
class AutoriteSuivanteP3Test {

    private fun emettreCertAppareil(
        pki: TestPki,
        cn: String,
        ou: String,
        pub: PublicKey,
        debut: Instant,
        fin: Instant,
    ): X509Certificate {
        val builder = JcaX509v3CertificateBuilder(
            X500Name.getInstance(pki.caCert.subjectX500Principal.encoded),
            BigInteger(64, SecureRandom()),
            Date.from(debut),
            Date.from(fin),
            X500Name("CN=$cn, OU=$ou"),
            pub,
        )
        builder.addExtension(Extension.basicConstraints, true, BasicConstraints(false))
        builder.addExtension(Extension.extendedKeyUsage, false, ExtendedKeyUsage(KeyPurposeId.id_kp_clientAuth))
        val signer = JcaContentSignerBuilder("SHA256withECDSA").build(pki.caKeys.private)
        return JcaX509CertificateConverter().getCertificate(builder.build(signer))
    }

    private fun confianceDeuxAc(
        ca1: TestPki,
        ca2: TestPki,
        caHl: TestPki,
    ): String {
        val pemsAppareils = CertificateChainValidator.toPem(listOf(ca1.caCert)) +
            CertificateChainValidator.toPem(listOf(ca2.caCert))
        val pemHl = CertificateChainValidator.toPem(listOf(caHl.caCert))
        return ca.technomagniaque.agentbus.bus.CanonicalJson.compact(
            linkedMapOf(
                "v" to 1,
                "organisations" to linkedMapOf(
                    "organisation-a" to linkedMapOf(
                        "ac_pem" to pemHl,
                        "ac_appareils_pem" to pemsAppareils,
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
                "certificats_revoques" to emptyList<Any>(),
            )
        )
    }

    @Test
    fun renouvellementParSecondeAcAccepteEtConnexionMtlsReussitEtTroisiemeAcRefusee() {
        val now = Instant.now().truncatedTo(ChronoUnit.SECONDS)
        val ca1 = TestPki("CA App 1", "organisation-a")
        val ca2 = TestPki("CA App 2", "organisation-a")
        val ca3 = TestPki("CA App 3 Inconnue", "organisation-a")
        val caHl = TestPki("CA HL", "organisation-a")

        val machine = "mob-p3"
        val kpTls = TestPki.ecKeyPair()
        val kpOrdres = TestPki.ecKeyPair()
        val aliasTls = KeyAliases.tlsAlias(machine)
        val aliasOrdres = KeyAliases.ordresAlias(machine, 1)
        val cnTls = KeyAliases.cnTls(machine)
        val cnOrdres = KeyAliases.cnOrdres(machine)

        // Certificats initiaux émis par CA1, expirant dans 10 jours (< fenêtre de 45 jours)
        val certTls1 = emettreCertAppareil(ca1, cnTls, "principal", kpTls.public, now.minus(Duration.ofDays(80)), now.plus(Duration.ofDays(10)))
        val certOrdres1 = emettreCertAppareil(ca1, cnOrdres, "principal", kpOrdres.public, now.minus(Duration.ofDays(80)), now.plus(Duration.ofDays(10)))

        val chaines = linkedMapOf(
            aliasTls to arrayOf(certTls1, ca1.caCert),
            aliasOrdres to arrayOf(certOrdres1, ca1.caCert),
        )
        val paires = mapOf(aliasTls to kpTls, aliasOrdres to kpOrdres)

        val fournisseur = object : FournisseurClesInscription {
            override val identiteMachine = machine
            override fun existe(alias: String) = alias in paires
            override fun estInvalidee(alias: String) = false
            override fun estCertifieeEnService(alias: String) = alias in chaines
            override fun assurerCleMaterielle(alias: String, defi: ByteArray) = NiveauMaterielCle.STRONGBOX
            override fun niveauMateriel(alias: String) = NiveauMaterielCle.STRONGBOX
            override fun construireCsrPem(alias: String) = ""
            override fun clePublique(alias: String): PublicKey = paires.getValue(alias).public
            override fun importerChaine(alias: String, chaine: Array<X509Certificate>) { chaines[alias] = chaine }
            override fun certificatActuel(alias: String) = chaines[alias]?.firstOrNull()
        }

        val zone = MaZone(
            zoneId = "zone-a",
            nomZone = "Zone A",
            organisationId = "organisation-a",
            nomOrganisation = "Org A",
            caPem = CertificateChainValidator.toPem(listOf(ca1.caCert)),
            caSha256 = CertificateChainValidator.sha256Certificat(ca1.caCert),
            identiteMachine = machine,
            serveurInscriptionUrl = "https://join.exemple.org:8443",
            groupe = RattachementGroupe("principal", TypeControleur.PRINCIPAL, "claude@serveur-a"),
            criticite = NiveauCriticite.STANDARD,
            acces = listOf(AccesPasserelle("127.0.0.1", 8883)),
            inscritLe = now.toString(),
            confianceJson = confianceDeuxAc(ca1, ca2, caHl),
        )

        var prochaineReponseAc = ca2
        val transport = object : TransportHttpsInscription {
            override fun postOuverture(url: String, chemin: String, corpsOctets: ByteArray, maxReponseOctets: Int) =
                error("inutile")
            override fun postPinne(url: String, chemin: String, corpsOctets: ByteArray, caCert: X509Certificate, maxReponseOctets: Int) =
                error("inutile")
            override fun postMtls(
                url: String,
                chemin: String,
                corpsOctets: ByteArray,
                caCert: X509Certificate,
                identiteClient: ClientIdentity,
                alternateSigner: java.security.Provider?,
                maxReponseOctets: Int,
            ): ReponseHttpsBrute {
                val fin = now.plus(Duration.ofDays(90))
                val cTls = emettreCertAppareil(prochaineReponseAc, cnTls, "principal", kpTls.public, now.minus(Duration.ofSeconds(60)), fin)
                val cOrdres = emettreCertAppareil(prochaineReponseAc, cnOrdres, "principal", kpOrdres.public, now.minus(Duration.ofSeconds(60)), fin)
                val body = ca.technomagniaque.agentbus.bus.CanonicalJson.compact(
                    linkedMapOf(
                        "machine" to machine,
                        "ca_pem" to CertificateChainValidator.toPem(listOf(prochaineReponseAc.caCert)),
                        "certificats" to linkedMapOf(
                            "tls" to CertificateChainValidator.toPem(listOf(cTls)),
                            "ordres" to CertificateChainValidator.toPem(listOf(cOrdres)),
                        ),
                        "expire" to ca.technomagniaque.agentbus.federation.LectureStricteProtocole.ecrireDateUtc(fin),
                    )
                ).toByteArray(Charsets.UTF_8)
                return ReponseHttpsBrute(200, body, ca2.server("join.exemple.org").certificate)
            }
        }

        val planificateur = object : PlanificateurRenouvellement {
            override fun planifier(alias: String, quand: Instant) {}
            override fun annuler(alias: String) {}
        }

        val clientInsc = ClientInscription(
            transport = transport,
            fournisseurClesParMachine = { fournisseur },
            fournisseurAttestationParMachine = { null },
            planificateur = planificateur,
            clock = Clock.fixed(now, ZoneOffset.UTC),
        )

        val identiteInitiale = ClientIdentity(aliasTls, { kpTls.private }, { chaines.getValue(aliasTls) })

        // 1) Passage à la seconde AC (CA2, épinglée dans ac_appareils_pem) -> doit réussir !
        val resCa2 = clientInsc.renouvelerSiNecessaire(zone, identiteInitiale, zone.confianceLocale())
        assertTrue(
            "P3 : le renouvellement par la seconde autorité (CA2) devait être accepté : $resCa2",
            resCa2 is ResultatRenouvellement.AJour && resCa2.renouvele,
        )
        val certTlsRenouvele = fournisseur.certificatActuel(aliasTls)!!
        assertEquals(ca2.caCert.subjectX500Principal, certTlsRenouvele.issuerX500Principal)

        // Vérifie que la couche réseau / mTLS accepte ce certificat renouvelé sous CA2 !
        val autorites = zone.autoritesAppareils()
        assertEquals(2, autorites.size)
        assertTrue(
            "P3 : NetworkEndpoints doit valider un certificat émis par la seconde autorité (CA2)",
            NetworkEndpoints.certificatEmisParAutoriteZone(certTlsRenouvele, zone),
        )
        val km = ClientIdentityKeyManager(
            ClientIdentity(aliasTls, { FakeStrongBox.OpaqueKey(kpTls.private) }, { chaines.getValue(aliasTls) }),
            autorites.map { it.subjectX500Principal },
        )
        assertNotNull(
            "ClientIdentityKeyManager doit présenter le certificat renouvelé même si le serveur demande CA2",
            km.chooseClientAlias(arrayOf("EC"), arrayOf(ca2.caCert.subjectX500Principal), null),
        )

        // Connexion mTLS réelle contre FakeTlsBroker acceptant CA2 !
        val srvValide = caHl.server("passerelle-1")
        val connecteLatch = CountDownLatch(1)
        FakeTlsBroker(
            pki = caHl,
            server = srvValide,
            groups = arrayOf(PostQuantumTls.GROUP),
            needClientAuth = true,
            sendConnack = true,
            clientCa = ca2,
        ).use { broker ->
            val access2 = InternetAccess(
                identity = ClientIdentity(aliasTls, { FakeStrongBox.OpaqueKey(kpTls.private) }, { chaines.getValue(aliasTls) }),
                alternateSigner = FakeStrongBox.provider,
            )
            val busClient = BusClient(
                ca = ca1.caCert,
                identiteMachine = zone.identiteMachine,
                instance = "inst1",
                listener = { st: BusState -> if (st.connection == "connecté") connecteLatch.countDown() },
                candidates = { listOf(Endpoint("127.0.0.1", broker.port, mutualTls = true, label = "gw")) },
                internet = { InternetAvailability.Ready(access2) },
                resolver = HostResolver { listOf(InetAddress.getLoopbackAddress()) },
                zone = zone,
            )
            try {
                busClient.connect()
                assertTrue("P3 : connexion mTLS réussie avec le certificat renouvelé par CA2", connecteLatch.await(15, TimeUnit.SECONDS))
            } finally {
                busClient.disconnectAndWait(1_500L)
            }
        }

        // 2) Troisième autorité inconnue (CA3) -> refusée, et anciens certificats (CA2) gardés !
        prochaineReponseAc = ca3
        // Forçons la fenêtre en avançant l'horloge de 60 jours pour déclencher le nouvel essai de renouvellement
        val clientInscTard = ClientInscription(
            transport = transport,
            fournisseurClesParMachine = { fournisseur },
            fournisseurAttestationParMachine = { null },
            planificateur = planificateur,
            clock = Clock.fixed(now.plus(Duration.ofDays(60)), ZoneOffset.UTC),
        )
        val resCa3 = clientInscTard.renouvelerSiNecessaire(zone, identiteInitiale, zone.confianceLocale())
        assertTrue(
            "P3 : une troisième autorité absente de ac_appareils_pem doit être refusée : $resCa3",
            resCa3 is ResultatRenouvellement.Refus,
        )
        assertEquals(
            "P3 : après un refus, les anciens certificats (CA2) doivent être conservés intacts",
            certTlsRenouvele,
            fournisseur.certificatActuel(aliasTls),
        )
    }
}
