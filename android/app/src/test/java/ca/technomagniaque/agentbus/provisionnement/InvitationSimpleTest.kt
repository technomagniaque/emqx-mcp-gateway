package ca.technomagniaque.agentbus.provisionnement

import ca.technomagniaque.agentbus.crypto.EnrolementFormat
import ca.technomagniaque.agentbus.crypto.KeyAliases
import ca.technomagniaque.agentbus.crypto.Pkcs10CsrBuilder
import ca.technomagniaque.agentbus.federation.CheminLien
import ca.technomagniaque.agentbus.federation.ConfigurationFederation
import ca.technomagniaque.agentbus.federation.GouvernanceZone
import ca.technomagniaque.agentbus.federation.NiveauCriticite
import ca.technomagniaque.agentbus.mqtt.Endpoint
import ca.technomagniaque.agentbus.mqtt.EndpointSelector
import ca.technomagniaque.agentbus.tls.TestPki
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.security.KeyPair
import java.security.PublicKey
import java.security.Signature
import java.security.cert.X509Certificate
import java.time.Clock
import java.time.Duration
import java.time.Instant
import java.time.ZoneOffset

class InvitationSimpleTest {

    private class FauxFournisseurClesEnMemoire : FournisseurClesInscription {
        private val pkiAttest = TestPki("Faux StrongBox Attestation Root")
        private val cles = linkedMapOf<String, KeyPair>()
        private val chaines = linkedMapOf<String, Array<X509Certificate>>()

        override fun existe(alias: String): Boolean = cles.containsKey(alias)
        override fun estInvalidee(alias: String): Boolean = false
        override fun aliasOrdresCourant(): String = KeyAliases.ORDRES
        override fun prochaineGenerationOrdres(): String = KeyAliases.ordresGeneration(2)
        override fun assurerCleStrongBox(alias: String, defi: ByteArray) {
            cles.getOrPut(alias) { TestPki.ecKeyPair() }
        }
        override fun estStrongBox(alias: String): Boolean = true
        override fun construireCsrPem(alias: String): String {
            val kp = cles.getValue(alias)
            val sig = Signature.getInstance("SHA256withECDSA").apply { initSign(kp.private) }
            return Pkcs10CsrBuilder.toPem(Pkcs10CsrBuilder.buildDer(KeyAliases.commonName(alias), kp.public, sig))
        }
        override fun chaineAttestationPem(alias: String): String =
            EnrolementFormat.toPem(listOf(pkiAttest.client(KeyAliases.commonName(alias)).certificate, pkiAttest.caCert))
        override fun clePublique(alias: String): PublicKey = cles.getValue(alias).public
        override fun certificatActuel(alias: String): X509Certificate? = chaines[alias]?.firstOrNull()
        override fun estCertifiee(alias: String, ca: X509Certificate): Boolean = chaines.containsKey(alias)
        override fun importerChaine(alias: String, chaine: Array<X509Certificate>) { chaines[alias] = chaine }
    }

    private fun planifCapture(cible: MutableList<String>): PlanificateurRenouvellement = object : PlanificateurRenouvellement {
        override fun planifier(alias: String, declencherA: Instant) { cible += alias }
        override fun annuler(alias: String) { cible.remove(alias) }
    }

    private val maintenant = Instant.now().truncatedTo(java.time.temporal.ChronoUnit.SECONDS)
    private val expireFutur = maintenant.plus(Duration.ofHours(2))

    private fun creerInvitationExemple(caSha256: String, code: String = "ABCD-EFGH-JKMN-PQRS"): InvitationProxy =
        InvitationProxy.creer(
            serviceInscriptionUrl = "https://join.apart.example:8443",
            proxyHost = "gw.apart.example",
            proxyPort = 8883,
            cheminLien = CheminLien.WAN_SANS_VPN,
            caSha256 = caSha256,
            codeCourt = code,
            expire = expireFutur,
            zoneId = "apart-lab",
            nomZone = "Apart-Lab",
            organisationId = "org-etienne",
            nomOrganisation = "Étienne",
            criticite = NiveauCriticite.STANDARD,
            coordinateurHost = "agy-cli",
        )

    @Test
    fun lienAgentbusEtCodeCourtHumainAllerRetourSansJargonEtSecretMasque() {
        val caHex = "a".repeat(64)
        val inv = creerInvitationExemple(caHex, code = "abcd efgh jkmn pqrs")

        // Normalisation du code court lisible (majuscules, groupes de 4, sans caractères ambigus)
        assertEquals("ABCD-EFGH-JKMN-PQRS", inv.codeCourt)
        assertFalse("le code ne doit jamais apparaître dans toString()", inv.toString().contains("ABCD"))
        assertTrue(inv.toString().contains("***REMOVED***"))

        // Lien profond agentbus://join?d=... (ouvert par la caméra système Android sans permission CAMERA)
        val uri = inv.versLienProfond()
        assertTrue(uri.startsWith("agentbus://join?d="))
        val relue = InvitationProxy.analyserEntreeUtilisateur(uri)
        assertEquals(inv, relue)

        // Partager -> AgentBus depuis un SMS/courriel : extrait le lien au milieu d'une phrase
        val depuisSms = InvitationProxy.analyserEntreeUtilisateur(
            "Salut ! Ouvre ceci pour connecter ton téléphone à Apart-Lab : $uri (valide 2 h)"
        )
        assertEquals(inv, depuisSms)

        // Rétrocompatibilité : un QR JSON v1 brut est aussi compris automatiquement
        val qrJson = inv.versQrInscription().toJson()
        val depuisQr = InvitationProxy.analyserEntreeUtilisateur(qrJson)
        assertEquals(inv.serviceInscriptionUrl, depuisQr.serviceInscriptionUrl)
        assertEquals(inv.caSha256, depuisQr.caSha256)
        assertEquals("apart-lab", depuisQr.zoneId)

        // Saisie manuelle « user simple » : adresse simple + code court + empreinte (sans taper de JSON)
        val saisieSimple = InvitationProxy.depuisSaisieManuelle(
            adresseProxy = "gw.apart.example",
            codeCourt = "abcd efgh-jkmn pqrs",
            caSha256 = caHex,
            nomZone = "Mon Labo",
            expire = expireFutur,
        )
        assertEquals("https://gw.apart.example:8443", saisieSimple.serviceInscriptionUrl)
        assertEquals("gw.apart.example", saisieSimple.proxyHost)
        assertEquals(8883, saisieSimple.proxyPort)
        assertEquals("ABCD-EFGH-JKMN-PQRS", saisieSimple.codeCourt)
        assertEquals("mon-labo", saisieSimple.zoneId)
    }

    @Test
    fun lienRefuseHttpClairCodeAmbiguEtPayloadTropGrand() {
        val caHex = "b".repeat(64)
        // Code court avec caractères ambigus ou trop court
        var echecCode = false
        try {
            InvitationProxy.normaliserCodeCourt("0000-OOOO")
        } catch (_: IllegalArgumentException) {
            echecCode = true
        }
        assertTrue("code court ambigu/trop court doit être refusé", echecCode)

        // Lien avec schéma inconnu
        var echecSchema = false
        try {
            InvitationProxy.analyserEntreeUtilisateur("http://evil.example/join?d=abc")
        } catch (_: IllegalArgumentException) {
            echecSchema = true
        }
        assertTrue("HTTP clair doit être refusé", echecSchema)

        // Entrée trop longue (> 4096 octets)
        var echecTaille = false
        try {
            InvitationProxy.analyserEntreeUtilisateur("agentbus://join?d=" + "A".repeat(5000))
        } catch (_: IllegalArgumentException) {
            echecTaille = true
        }
        assertTrue("lien trop volumineux doit être refusé", echecTaille)

        // Empreinte invalide
        var echecCa = false
        try {
            InvitationProxy.depuisSaisieManuelle("gw.example", "ABCD-EFGH-JKMN-PQRS", "pas-un-sha256", "Lab", expireFutur)
        } catch (_: IllegalArgumentException) {
            echecCa = true
        }
        assertTrue(echecCa)
    }

    @Test
    fun assistantConfigurationSimpleInscritConfigureBrokerEtZoneEnUnSeulGesteSansAdb() {
        val pki = TestPki("Apart-Lab CA")
        val caHex = QrInscription.sha256Certificat(pki.caCert)
        val inv = creerInvitationExemple(caHex)

        val cles = FauxFournisseurClesEnMemoire()
        val fauxService = FauxServiceInscription(
            pki = pki,
            clock = Clock.fixed(maintenant, ZoneOffset.UTC),
        ).apply { ajouterCode(inv.versQrInscription().code, expireFutur) }
        val planif = mutableListOf<String>()
        val manager = ProvisionnementManager(
            service = fauxService,
            cles = cles,
            planificateur = planifCapture(planif),
            clock = Clock.fixed(maintenant, ZoneOffset.UTC),
        )

        var endpointEnregistre: Endpoint? = null
        var federationEnregistree: ConfigurationFederation? = null
        val assistant = AssistantConfigurationSimple(
            provisionnement = manager,
            enregistrerEndpoint = { ep -> endpointEnregistre = ep },
            chargerFederation = { federationEnregistree },
            enregistrerFederation = { cfg -> federationEnregistree = cfg },
            clock = Clock.fixed(maintenant, ZoneOffset.UTC),
        )

        val resultat = assistant.rejoindreAvecInvitation(inv)
        assertTrue("l'inscription 1-clic doit réussir : $resultat", resultat is ResultatConfigurationSimple.ConnectePret)
        val ok = resultat as ResultatConfigurationSimple.ConnectePret
        assertEquals("Apart-Lab", ok.nomZone)
        assertEquals("gw.apart.example:8883 (mTLS)", ok.pointAcces)
        assertNotNull(endpointEnregistre)
        assertEquals("gw.apart.example", endpointEnregistre!!.host)
        assertEquals(8883, endpointEnregistre!!.port)
        assertTrue(endpointEnregistre!!.mutualTls)

        // Fédération automatiquement créée avec la zone et son AC épinglée (zéro règle inter-zone par défaut)
        assertNotNull(federationEnregistree)
        assertEquals("apart-lab", federationEnregistree!!.zoneLocale)
        assertEquals(1, federationEnregistree!!.zones.size)
        assertTrue("refus par défaut inter-zones : 0 règle automatique", federationEnregistree!!.regles.isEmpty())
        assertEquals(2, planif.size) // tls + ordres planifiés pour renouvellement auto
    }

    @Test
    fun ajouterUneDeuxiemeZoneParLienEnrichitFederationSansOuvrirDeDroitsAutomatiques() {
        val pki1 = TestPki("Apart-Lab CA")
        val pki2 = TestPki("Raye CA")
        val ca1 = QrInscription.sha256Certificat(pki1.caCert)
        val ca2 = QrInscription.sha256Certificat(pki2.caCert)

        var federation: ConfigurationFederation? = ConfigurationFederation.localeParDefaut(
            zoneId = "apart-lab",
            nomZone = "Apart-Lab",
            organisationId = "org-etienne",
            nomOrganisation = "Étienne",
            caSha256 = ca1,
            brokerEndpoint = EndpointSelector.uniqueEndpoint("gw.apart.example", 8883),
        )

        val invRaye = InvitationProxy(
            version = 1,
            serviceInscriptionUrl = "https://join.raye.example:8443",
            proxyHost = "gw.raye.example",
            proxyPort = 8883,
            cheminLien = CheminLien.WAN_SANS_VPN,
            caSha256 = ca2,
            codeCourt = "WXYZ-2345-6789-ABCD",
            expire = expireFutur,
            zoneId = "raye",
            nomZone = "Production rayelinux.com",
            organisationId = "org-ami",
            nomOrganisation = "Ami (Raye)",
            criticite = NiveauCriticite.PRODUCTION_CRITIQUE,
            coordinateurHost = "raye-coord",
        )

        // Aperçu humain avant confirmation : affiche clairement l'avertissement production
        val apercu = AssistantConfigurationSimple.preparerApercuHumain(invRaye)
        assertTrue(apercu.avertissement != null && apercu.avertissement!!.contains("production", ignoreCase = true))

        // Ajout de la zone à la fédération existante (sans perdre apart-lab et sans autoriser de traversée par défaut)
        val cles = FauxFournisseurClesEnMemoire()
        val fauxService = FauxServiceInscription(
            pki = pki2,
            clock = Clock.fixed(maintenant, ZoneOffset.UTC),
        ).apply { ajouterCode(invRaye.versQrInscription().code, expireFutur) }
        val manager = ProvisionnementManager(
            service = fauxService,
            cles = cles,
            planificateur = planifCapture(mutableListOf()),
            clock = Clock.fixed(maintenant, ZoneOffset.UTC),
        )
        val assistant = AssistantConfigurationSimple(
            provisionnement = manager,
            enregistrerEndpoint = {},
            chargerFederation = { federation },
            enregistrerFederation = { federation = it },
            clock = Clock.fixed(maintenant, ZoneOffset.UTC),
        )

        val res = assistant.rejoindreAvecInvitation(invRaye)
        assertTrue(res is ResultatConfigurationSimple.ConnectePret)
        assertEquals(2, federation!!.zones.size)
        assertEquals("apart-lab", federation!!.zoneLocale) // zone locale existante préservée
        assertNotNull(federation!!.zone("raye"))
        assertEquals(GouvernanceZone.ORGANISATION_UNIQUE, federation!!.zone("raye")!!.gouvernance)
        assertTrue("aucune traversée ouverte sans accord explicite", federation!!.regles.isEmpty())
    }

    @Test
    fun assistantRefuseZoneConflictuelleSansEcrireEndpointNiFederation() {
        val pki1 = TestPki("Apart-Lab CA")
        val pki2 = TestPki("Apart-Lab Pirate CA")
        val ca1 = QrInscription.sha256Certificat(pki1.caCert)
        val ca2 = QrInscription.sha256Certificat(pki2.caCert)

        val federationExistante = ConfigurationFederation.localeParDefaut(
            zoneId = "apart-lab",
            nomZone = "Apart-Lab",
            organisationId = "org-etienne",
            nomOrganisation = "Étienne",
            caSha256 = ca1,
            brokerEndpoint = EndpointSelector.uniqueEndpoint("gw.apart.example", 8883),
        )
        val invConflit = creerInvitationExemple(ca2) // même zoneId et orgId, autre AC !

        val cles = FauxFournisseurClesEnMemoire()
        val fauxService = FauxServiceInscription(
            pki = pki2,
            clock = Clock.fixed(maintenant, ZoneOffset.UTC),
        ).apply { ajouterCode(invConflit.versQrInscription().code, expireFutur) }
        val manager = ProvisionnementManager(
            service = fauxService,
            cles = cles,
            planificateur = planifCapture(mutableListOf()),
            clock = Clock.fixed(maintenant, ZoneOffset.UTC),
        )

        var endpointEcrit = false
        var federationEcrite = false
        val assistant = AssistantConfigurationSimple(
            provisionnement = manager,
            enregistrerEndpoint = { endpointEcrit = true },
            chargerFederation = { federationExistante },
            enregistrerFederation = { federationEcrite = true },
            clock = Clock.fixed(maintenant, ZoneOffset.UTC),
        )

        val res = assistant.rejoindreAvecInvitation(invConflit)
        assertTrue("A2 : conflit via assistant doit échouer : $res", res is ResultatConfigurationSimple.EchecSimple)
        assertFalse("A2 : aucun endpoint ne doit être écrit en cas de conflit", endpointEcrit)
        assertFalse("A2 : aucune fédération ne doit être écrite en cas de conflit", federationEcrite)
    }

    @Test
    fun apercuLienNePresentePasLaCriticiteCommeUnFait() {
        val caHex = "c".repeat(64)
        val invProd = creerInvitationExemple(caHex).copy(criticite = NiveauCriticite.PRODUCTION_CRITIQUE)
        val apercuProd = AssistantConfigurationSimple.preparerApercuHumain(invProd)
        assertTrue("A15 : le titre doit signaler un lien non vérifié", apercuProd.titre.contains("non vérifié", ignoreCase = true))
        assertTrue("A15 : le résumé doit signaler un lien non vérifié", apercuProd.resume.contains("non vérifié", ignoreCase = true))
        assertNotNull(apercuProd.avertissement)
        assertTrue(apercuProd.avertissement!!.contains("production", ignoreCase = true))
        assertTrue("A15 : la criticité du lien ne doit pas être présentée comme un fait", apercuProd.avertissement!!.contains("non vérifié", ignoreCase = true))

        val invStd = creerInvitationExemple(caHex).copy(criticite = NiveauCriticite.STANDARD)
        val apercuStd = AssistantConfigurationSimple.preparerApercuHumain(invStd)
        assertNotNull("A15 : même un lien annoncé STANDARD doit avertir qu'il est non vérifié", apercuStd.avertissement)
        assertTrue(apercuStd.avertissement!!.contains("non vérifié", ignoreCase = true))
    }
}
