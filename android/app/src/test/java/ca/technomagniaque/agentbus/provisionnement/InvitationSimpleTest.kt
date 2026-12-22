package ca.technomagniaque.agentbus.provisionnement

import ca.technomagniaque.agentbus.crypto.CertificateChainValidator
import ca.technomagniaque.agentbus.crypto.KeyAliases
import ca.technomagniaque.agentbus.crypto.NiveauMaterielCle
import ca.technomagniaque.agentbus.crypto.Pkcs10CsrBuilder
import ca.technomagniaque.agentbus.federation.CheminLien
import ca.technomagniaque.agentbus.federation.MaZone
import ca.technomagniaque.agentbus.federation.NiveauCriticite
import ca.technomagniaque.agentbus.federation.RattachementGroupe
import ca.technomagniaque.agentbus.federation.TypeControleur
import ca.technomagniaque.agentbus.federation.ZoneDejaJointeException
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

    private class FauxFournisseurClesEnMemoire(
        override val identiteMachine: String = "telephone-x7k2",
    ) : FournisseurClesInscription {
        private val pkiAttest = TestPki("Faux StrongBox Attestation Root", "Attest")
        private val cles = linkedMapOf<String, KeyPair>()
        private val chaines = linkedMapOf<String, Array<X509Certificate>>()

        override fun existe(alias: String): Boolean = cles.containsKey(alias)
        override fun estInvalidee(alias: String): Boolean = false
        override fun aliasOrdresCourant(): String = KeyAliases.ordresAlias(identiteMachine, 1)
        override fun prochaineGenerationOrdres(): String = KeyAliases.ordresAlias(identiteMachine, 2)
        override fun assurerCleMaterielle(alias: String, defi: ByteArray): NiveauMaterielCle {
            cles.getOrPut(alias) { TestPki.ecKeyPair() }
            return NiveauMaterielCle.STRONGBOX
        }
        override fun niveauMateriel(alias: String): NiveauMaterielCle? =
            if (cles.containsKey(alias)) NiveauMaterielCle.STRONGBOX else null
        override fun construireCsrPem(alias: String): String {
            val kp = cles.getValue(alias)
            val sig = Signature.getInstance("SHA256withECDSA").apply { initSign(kp.private) }
            return Pkcs10CsrBuilder.toPem(
                Pkcs10CsrBuilder.buildDer(KeyAliases.commonName(identiteMachine, alias), kp.public, sig)
            )
        }
        override fun chaineAttestationPem(alias: String): String =
            CertificateChainValidator.toPem(
                listOf(pkiAttest.client(KeyAliases.commonName(identiteMachine, alias)).certificate, pkiAttest.caCert)
            )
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

    private fun creerInvitationExemple(
        caSha256: String,
        code: String = "ABCD-EFGH-JKMN-PQRS",
        zoneId: String = "zone-exemple",
        nomZone: String = "Zone Exemple",
        orgId: String = "org-exemple",
    ): InvitationProxy =
        InvitationProxy.creer(
            serviceInscriptionUrl = "https://join.exemple.org:8443",
            proxyHost = "gw.exemple.org",
            proxyPort = 8883,
            cheminLien = CheminLien.WAN_SANS_VPN,
            caSha256 = caSha256,
            codeCourt = code,
            expire = expireFutur,
            zoneId = zoneId,
            nomZone = nomZone,
            organisationId = orgId,
            nomOrganisation = "Organisation Exemple",
            criticite = NiveauCriticite.STANDARD,
            coordinateurHost = "coord-exemple",
        )

    @Test
    fun lienAgentbusEtCodeCourtHumainAllerRetourSansJargonEtSecretMasque() {
        val caHex = "a".repeat(64)
        val inv = creerInvitationExemple(caHex, code = "abcd efgh jkmn pqrs")

        assertEquals("ABCD-EFGH-JKMN-PQRS", inv.codeCourt)
        assertFalse(inv.toString().contains("ABCD"))
        assertTrue(inv.toString().contains("***REMOVED***"))

        val uri = inv.versLienProfond()
        assertTrue(uri.startsWith("agentbus://join?d="))
        val relue = InvitationProxy.analyserEntreeUtilisateur(uri)
        assertEquals(inv, relue)

        val depuisSms = InvitationProxy.analyserEntreeUtilisateur(
            "Salut ! Ouvre ceci pour connecter ton téléphone à Zone Exemple : $uri (valide 2 h)"
        )
        assertEquals(inv, depuisSms)

        val qrJson = inv.versQrInscription().toJson()
        val depuisQr = InvitationProxy.analyserEntreeUtilisateur(qrJson)
        assertEquals(inv.serviceInscriptionUrl, depuisQr.serviceInscriptionUrl)
        assertEquals(inv.caSha256, depuisQr.caSha256)
        assertEquals("zone-exemple", depuisQr.zoneId)

        val saisieSimple = InvitationProxy.depuisSaisieManuelle(
            adresseProxy = "gw.exemple.org",
            codeCourt = "abcd efgh-jkmn pqrs",
            caSha256 = caHex,
            nomZone = "Mon Site",
            expire = expireFutur,
        )
        assertEquals("https://gw.exemple.org:8443", saisieSimple.serviceInscriptionUrl)
        assertEquals("gw.exemple.org", saisieSimple.proxyHost)
        assertEquals(8883, saisieSimple.proxyPort)
        assertEquals("ABCD-EFGH-JKMN-PQRS", saisieSimple.codeCourt)
        assertEquals("mon-site", saisieSimple.zoneId)
    }

    @Test
    fun lienRefuseHttpClairCodeAmbiguEtPayloadTropGrand() {
        var echecCode = false
        try { InvitationProxy.normaliserCodeCourt("0000-OOOO") } catch (_: IllegalArgumentException) { echecCode = true }
        assertTrue(echecCode)

        var echecSchema = false
        try { InvitationProxy.analyserEntreeUtilisateur("http://evil.example/join?d=abc") } catch (_: IllegalArgumentException) { echecSchema = true }
        assertTrue(echecSchema)

        var echecTaille = false
        try { InvitationProxy.analyserEntreeUtilisateur("agentbus://join?d=" + "A".repeat(5000)) } catch (_: IllegalArgumentException) { echecTaille = true }
        assertTrue(echecTaille)

        var echecCa = false
        try { InvitationProxy.depuisSaisieManuelle("gw.example", "ABCD-EFGH-JKMN-PQRS", "pas-un-sha256", "Site", expireFutur) } catch (_: IllegalArgumentException) { echecCa = true }
        assertTrue(echecCa)
    }

    @Test
    fun assistantInscritMaZoneUniqueAvecIdentiteAcEtGroupeSansDroitsLocaux() {
        val pki = TestPki("Zone Exemple CA", "Organisation Exemple")
        val caHex = QrInscription.sha256Certificat(pki.caCert)
        val inv = creerInvitationExemple(caHex)

        val cles = FauxFournisseurClesEnMemoire("telephone-x7k2")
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

        var zoneEnregistree: MaZone? = null
        val assistant = AssistantConfigurationSimple(
            provisionnement = manager,
            identiteMachine = "telephone-x7k2",
            verifierAjoutZone = { if (zoneEnregistree != null) throw ZoneDejaJointeException("déjà jointe") },
            enregistrerNouvelleZone = { z -> zoneEnregistree = z },
            clock = Clock.fixed(maintenant, ZoneOffset.UTC),
        )

        val groupe = RattachementGroupe("groupe-a", TypeControleur.SOUS_CONTROLEUR, "controleur@coord-exemple")
        val resultat = assistant.rejoindreAvecInvitation(inv, groupe)
        assertTrue("l'inscription doit réussir : $resultat", resultat is ResultatConfigurationSimple.ConnectePret)
        val ok = resultat as ResultatConfigurationSimple.ConnectePret
        assertEquals("Zone Exemple", ok.nomZone)
        assertEquals("gw.exemple.org:8883 (mTLS)", ok.pointAcces)

        assertNotNull(zoneEnregistree)
        assertEquals("zone-exemple", zoneEnregistree!!.zoneId)
        assertEquals("telephone-x7k2", zoneEnregistree!!.identiteMachine)
        assertEquals(groupe, zoneEnregistree!!.groupe)
        assertEquals(caHex, zoneEnregistree!!.caSha256)
        assertEquals(2, planif.size)
    }

    @Test
    fun secondeInvitationRefuseeSansRienModifierQuandUneZoneEstDejaJointe() {
        val pki1 = TestPki("Zone A CA", "Org A")
        val pki2 = TestPki("Zone B CA", "Org B")
        val ca1 = QrInscription.sha256Certificat(pki1.caCert)
        val ca2 = QrInscription.sha256Certificat(pki2.caCert)

        val inv1 = creerInvitationExemple(ca1, zoneId = "zone-a", nomZone = "Zone A", orgId = "org-a")
        val inv2 = creerInvitationExemple(ca2, code = "WXYZ-2345-6789-ABCD", zoneId = "zone-b", nomZone = "Zone B", orgId = "org-b")

        val cles1 = FauxFournisseurClesEnMemoire("telephone-x7k2")
        val service1 = FauxServiceInscription(pki = pki1, clock = Clock.fixed(maintenant, ZoneOffset.UTC))
            .apply { ajouterCode(inv1.versQrInscription().code, expireFutur) }
        var zoneCourante: MaZone? = null
        val assistant1 = AssistantConfigurationSimple(
            provisionnement = ProvisionnementManager(service1, cles1, planifCapture(mutableListOf()), Clock.fixed(maintenant, ZoneOffset.UTC)),
            identiteMachine = "telephone-x7k2",
            verifierAjoutZone = { if (zoneCourante != null) throw ZoneDejaJointeException("Une zone est déjà configurée.") },
            enregistrerNouvelleZone = { z -> zoneCourante = z },
            clock = Clock.fixed(maintenant, ZoneOffset.UTC),
        )
        assertTrue(assistant1.rejoindreAvecInvitation(inv1) is ResultatConfigurationSimple.ConnectePret)
        val jsonAvant = zoneCourante!!.toJson()

        // A6 : seconde invitation refusée sans même contacter le service d'inscription ni modifier la zone existante
        val service2 = FauxServiceInscription(pki = pki2, clock = Clock.fixed(maintenant, ZoneOffset.UTC))
            .apply { ajouterCode(inv2.versQrInscription().code, expireFutur) }
        val assistant2 = AssistantConfigurationSimple(
            provisionnement = ProvisionnementManager(service2, cles1, planifCapture(mutableListOf()), Clock.fixed(maintenant, ZoneOffset.UTC)),
            identiteMachine = "telephone-x7k2",
            verifierAjoutZone = { if (zoneCourante != null) throw ZoneDejaJointeException("Une zone est déjà configurée.") },
            enregistrerNouvelleZone = { z -> zoneCourante = z },
            clock = Clock.fixed(maintenant, ZoneOffset.UTC),
        )
        val refus = assistant2.rejoindreAvecInvitation(inv2)
        assertTrue("A6 : seconde invitation doit être refusée : $refus", refus is ResultatConfigurationSimple.EchecSimple)
        assertEquals(0, service2.appelsDefi)
        assertEquals(0, service2.appelsInscrire)
        assertEquals(jsonAvant, zoneCourante!!.toJson())
    }

    @Test
    fun apercuLienNePresentePasLaCriticiteCommeUnFait() {
        val caHex = "c".repeat(64)
        val invProd = creerInvitationExemple(caHex).copy(criticite = NiveauCriticite.PRODUCTION_CRITIQUE)
        val apercuProd = AssistantConfigurationSimple.preparerApercuHumain(invProd)
        assertTrue(apercuProd.titre.contains("non vérifié", ignoreCase = true))
        assertTrue(apercuProd.resume.contains("non vérifié", ignoreCase = true))
        assertNotNull(apercuProd.avertissement)
        assertTrue(apercuProd.avertissement!!.contains("production", ignoreCase = true))
        assertTrue(apercuProd.avertissement!!.contains("non vérifié", ignoreCase = true))

        val invStd = creerInvitationExemple(caHex).copy(criticite = NiveauCriticite.STANDARD)
        val apercuStd = AssistantConfigurationSimple.preparerApercuHumain(invStd)
        assertNotNull(apercuStd.avertissement)
        assertTrue(apercuStd.avertissement!!.contains("non vérifié", ignoreCase = true))
    }
}
