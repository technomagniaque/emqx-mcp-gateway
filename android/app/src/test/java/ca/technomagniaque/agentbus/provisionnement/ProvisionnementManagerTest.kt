package ca.technomagniaque.agentbus.provisionnement

import ca.technomagniaque.agentbus.crypto.CertificateChainValidator
import ca.technomagniaque.agentbus.crypto.KeyAliases
import ca.technomagniaque.agentbus.crypto.NiveauMaterielCle
import ca.technomagniaque.agentbus.crypto.Pkcs10CsrBuilder
import ca.technomagniaque.agentbus.tls.TestPki
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.PublicKey
import java.security.Signature
import java.security.cert.X509Certificate
import java.time.Clock
import java.time.Duration
import java.time.Instant
import java.time.ZoneOffset
import java.time.temporal.ChronoUnit

class ProvisionnementManagerTest {

    private class HorlogeMutable(var instant: Instant) : Clock() {
        override fun getZone() = ZoneOffset.UTC
        override fun withZone(zone: java.time.ZoneId?) = this
        override fun instant(): Instant = instant
        fun avancer(d: Duration) { instant = instant.plus(d) }
    }

    private class FauxPlanificateur : PlanificateurRenouvellement {
        val planifies = linkedMapOf<String, Instant>()
        override fun planifier(alias: String, declencherA: Instant) { planifies[alias] = declencherA }
        override fun annuler(alias: String) { planifies.remove(alias) }
    }

    private class FauxFournisseurCles(override val identiteMachine: String = "telephone-test") : FournisseurClesInscription {
        private val pkiAttest = TestPki("Faux StrongBox Attestation Root", "Attest")
        val cles = linkedMapOf<String, KeyPair>()
        val defis = linkedMapOf<String, ByteArray>()
        val chaines = linkedMapOf<String, Array<X509Certificate>>()
        val invalidees = mutableSetOf<String>()
        var forcerNonStrongBox = false
        var forcerTeeSansStrongBox = false
        var forcerCleLogicielle = false
        var forcerRsa: String? = null

        override fun existe(alias: String): Boolean = cles.containsKey(alias)
        override fun estInvalidee(alias: String): Boolean = invalidees.contains(alias)

        override fun aliasOrdresCourant(): String =
            cles.keys.filter { KeyAliases.isOrdres(identiteMachine, it) }
                .maxByOrNull { KeyAliases.generationOrdres(identiteMachine, it) ?: 0 }
                ?: KeyAliases.ordresAlias(identiteMachine, 1)

        override fun prochaineGenerationOrdres(): String =
            KeyAliases.ordresAlias(
                identiteMachine,
                (KeyAliases.generationOrdres(identiteMachine, aliasOrdresCourant()) ?: 1) + 1,
            )

        override fun assurerCleMaterielle(alias: String, defi: ByteArray): NiveauMaterielCle {
            if (forcerNonStrongBox) throw IllegalStateException("ni StrongBox ni TEE matériel disponible (simulation)")
            if (!cles.containsKey(alias)) {
                val kp = if (forcerRsa == alias) {
                    KeyPairGenerator.getInstance("RSA").apply { initialize(2048) }.generateKeyPair()
                } else {
                    TestPki.ecKeyPair()
                }
                cles[alias] = kp
                defis[alias] = defi.copyOf()
            }
            return when {
                forcerCleLogicielle -> throw IllegalStateException("clé logicielle refusée (simulation)")
                forcerTeeSansStrongBox -> NiveauMaterielCle.TEE_MATERIEL
                else -> NiveauMaterielCle.STRONGBOX
            }
        }

        override fun niveauMateriel(alias: String): NiveauMaterielCle? = when {
            !cles.containsKey(alias) -> null
            forcerNonStrongBox || forcerCleLogicielle -> null
            forcerTeeSansStrongBox -> NiveauMaterielCle.TEE_MATERIEL
            else -> NiveauMaterielCle.STRONGBOX
        }

        override fun construireCsrPem(alias: String): String {
            val kp = cles.getValue(alias)
            val sig = Signature.getInstance("SHA256withECDSA").apply { initSign(kp.private) }
            val der = Pkcs10CsrBuilder.buildDer(KeyAliases.commonName(identiteMachine, alias), kp.public, sig)
            return Pkcs10CsrBuilder.toPem(der)
        }

        override fun chaineAttestationPem(alias: String): String {
            val cert = pkiAttest.client(KeyAliases.commonName(identiteMachine, alias)).certificate
            return CertificateChainValidator.toPem(listOf(cert, pkiAttest.caCert))
        }

        override fun clePublique(alias: String): PublicKey = cles.getValue(alias).public
        override fun certificatActuel(alias: String): X509Certificate? = chaines[alias]?.firstOrNull()

        override fun estCertifiee(alias: String, ca: X509Certificate): Boolean {
            val chain = chaines[alias] ?: return false
            return chain.size >= 2 && chain[0].issuerX500Principal == ca.subjectX500Principal
        }

        override fun importerChaine(alias: String, chaine: Array<X509Certificate>) {
            chaines[alias] = chaine
        }
    }

    private val identite = "telephone-test"
    private val aliasTls = KeyAliases.tlsAlias(identite)
    private val aliasOrdres = KeyAliases.ordresAlias(identite, 1)
    private val now = Instant.now().truncatedTo(ChronoUnit.SECONDS)
    private val codeUnique = "ENROL-UNIQUE-2026-XYZ-0001"

    private fun setup(
        validite: Duration = Duration.ofHours(12),
        marge: Duration = Duration.ofHours(3),
    ): ContexteTest {
        val horloge = HorlogeMutable(now)
        val service = FauxServiceInscription(clock = horloge, validiteCertificat = validite)
        service.ajouterCode(codeUnique, now.plus(Duration.ofHours(1)))
        val cles = FauxFournisseurCles(identite)
        val planif = FauxPlanificateur()
        val manager = ProvisionnementManager(
            service = service,
            cles = cles,
            planificateur = planif,
            clock = horloge,
            margeRenouvellement = marge,
        )
        val qr = QrInscription(
            version = 1,
            serviceUrl = "https://inscription.example:8443",
            caSha256 = QrInscription.sha256Certificat(service.pki.caCert),
            code = codeUnique,
            expire = now.plus(Duration.ofHours(1)),
        )
        return ContexteTest(horloge, service, cles, planif, manager, qr)
    }

    private data class ContexteTest(
        val horloge: HorlogeMutable,
        val service: FauxServiceInscription,
        val cles: FauxFournisseurCles,
        val planif: FauxPlanificateur,
        val manager: ProvisionnementManager,
        val qr: QrInscription,
    )

    @Test
    fun inscriptionInitialeCompletePuisRefusReutilisationDuCode() {
        val (_, service, cles, planif, manager, qr) = setup()

        val etat = manager.inscrireAvecQr(qr)

        assertEquals(PhaseProvisionnement.INSCRIT, etat.phase)
        assertNull(etat.derniereErreur)
        assertEquals(qr.caSha256, etat.caEmpreinteEpinglee)
        assertNotNull(etat.caPem)
        assertTrue(cles.estCertifiee(aliasTls, service.pki.caCert))
        assertTrue(cles.estCertifiee(aliasOrdres, service.pki.caCert))
        assertTrue(cles.defis.getValue(aliasTls).size >= 16)
        assertTrue(cles.defis.getValue(aliasOrdres).size >= 16)
        assertEquals(now.plus(Duration.ofHours(9)), planif.planifies[aliasTls])
        assertEquals(now.plus(Duration.ofHours(9)), planif.planifies[aliasOrdres])
        assertFalse(etat.toString().contains(codeUnique))
        assertFalse(etat.message.contains(codeUnique))

        val etat2 = manager.inscrireAvecQr(qr)
        assertEquals(PhaseProvisionnement.ERREUR, etat2.phase)
        assertTrue(etat2.derniereErreur.orEmpty().contains("CODE_DEJA_UTILISE"))
    }

    @Test
    fun refuseQrExpireAvantToutAppelReseau() {
        val (horloge, service, _, _, manager, qr) = setup()
        horloge.avancer(Duration.ofHours(2))

        val etat = manager.inscrireAvecQr(qr)

        assertEquals(PhaseProvisionnement.ERREUR, etat.phase)
        assertEquals(0, service.appelsDefi)
        assertEquals(0, service.appelsInscrire)
        assertTrue(etat.derniereErreur.orEmpty().contains("expiré"))
    }

    @Test
    fun refuseToutesReponsesHostilesSansImporterAucunCertificat() {
        val pannes = listOf(
            FauxServiceInscription.PanneHostile.MAUVAISE_AC to "épinglée",
            FauxServiceInscription.PanneHostile.AC_NON_CA to "épinglée",
            FauxServiceInscription.PanneHostile.CLE_PUBLIQUE_DIFFERENTE to "ne correspond pas",
            FauxServiceInscription.PanneHostile.MAUVAIS_CN to "sujet",
            FauxServiceInscription.PanneHostile.CERTIFICAT_EXPIRE to "validité",
            FauxServiceInscription.PanneHostile.ATTESTATION_REFUSEE to "ATTESTATION_REFUSEE",
            FauxServiceInscription.PanneHostile.ERREUR_RESEAU to "simulation",
        )
        for ((panne, attendu) in pannes) {
            val (_, service, cles, planif, manager, qr) = setup()
            service.panne = panne

            val etat = manager.inscrireAvecQr(qr)

            assertEquals("panne $panne devrait échouer", PhaseProvisionnement.ERREUR, etat.phase)
            assertTrue("panne $panne : '$attendu' attendu dans '${etat.derniereErreur}'",
                etat.derniereErreur.orEmpty().contains(attendu))
            assertTrue(cles.chaines.isEmpty())
            assertTrue(planif.planifies.isEmpty())
        }
    }

    @Test
    fun refuseCleRsaSansContacterService() {
        val (_, service, cles, _, manager, qr) = setup()
        cles.forcerRsa = aliasTls

        val etat = manager.inscrireAvecQr(qr)

        assertEquals(PhaseProvisionnement.ERREUR, etat.phase)
        assertEquals(0, service.appelsInscrire)
        assertTrue(etat.derniereErreur.orEmpty().contains("ECDSA"))
    }

    @Test
    fun renouvellementAutomatiqueAvecHorlogeInjectable() {
        val (horloge, service, cles, planif, manager, qr) = setup(
            validite = Duration.ofHours(12),
            marge = Duration.ofHours(3),
        )
        assertEquals(PhaseProvisionnement.INSCRIT, manager.inscrireAvecQr(qr).phase)
        val serieInitiale = cles.certificatActuel(aliasTls)!!.serialNumber

        horloge.avancer(Duration.ofHours(4))
        val etatTot = manager.verifierEtRenouvelerSiNecessaire(qr.caSha256)
        assertEquals(PhaseProvisionnement.INSCRIT, etatTot.phase)
        assertEquals(0, service.appelsRenouveler)
        assertEquals(serieInitiale, cles.certificatActuel(aliasTls)!!.serialNumber)

        horloge.avancer(Duration.ofHours(6))
        val etatRenouvele = manager.verifierEtRenouvelerSiNecessaire(qr.caSha256)
        assertEquals("erreur inattendue : ${etatRenouvele.derniereErreur}", PhaseProvisionnement.INSCRIT, etatRenouvele.phase)
        assertEquals(2, service.appelsRenouveler)
        assertFalse(serieInitiale == cles.certificatActuel(aliasTls)!!.serialNumber)
        assertEquals(horloge.instant.plus(Duration.ofHours(9)), planif.planifies[aliasTls])
    }

    @Test
    fun certificatDejaExpireDemandeNouvelleInvitationSansTenterMtls() {
        val (horloge, service, _, _, manager, qr) = setup(validite = Duration.ofHours(12))
        assertEquals(PhaseProvisionnement.INSCRIT, manager.inscrireAvecQr(qr).phase)

        horloge.avancer(Duration.ofHours(13))
        val etat = manager.verifierEtRenouvelerSiNecessaire(qr.caSha256)

        assertEquals(PhaseProvisionnement.REINSCRIPTION_REQUISE, etat.phase)
        assertEquals(0, service.appelsRenouveler)
        assertEquals(StatutCle.EXPIRE, etat.cles[aliasTls]?.statut)
    }

    @Test
    fun rotationCleOrdresInvalideeGardeLAncienneCle() {
        val (_, service, cles, _, manager, qr) = setup()
        assertEquals(PhaseProvisionnement.INSCRIT, manager.inscrireAvecQr(qr).phase)
        cles.invalidees += aliasOrdres
        val code2 = "ENROL-UNIQUE-2026-ROT-0002"
        service.ajouterCode(code2, now.plus(Duration.ofHours(1)))
        val qr2 = qr.copy(code = code2)

        val etat = manager.inscrireAvecQr(qr2)

        assertEquals(PhaseProvisionnement.INSCRIT, etat.phase)
        assertTrue(cles.existe(aliasOrdres))
        val gen2 = KeyAliases.ordresAlias(identite, 2)
        assertTrue(cles.estCertifiee(gen2, service.pki.caCert))
        assertNotNull(etat.cles[gen2])
    }

    @Test
    fun erreurReseauPendantRenouvellementGardeCertificatValide() {
        val (horloge, service, cles, _, manager, qr) = setup(
            validite = Duration.ofHours(12),
            marge = Duration.ofHours(3),
        )
        assertEquals(PhaseProvisionnement.INSCRIT, manager.inscrireAvecQr(qr).phase)
        val serieInitiale = cles.certificatActuel(aliasTls)!!.serialNumber

        horloge.avancer(Duration.ofHours(10))
        service.panne = FauxServiceInscription.PanneHostile.ERREUR_RESEAU
        val etat = manager.verifierEtRenouvelerSiNecessaire(qr.caSha256)

        assertEquals(PhaseProvisionnement.ERREUR, etat.phase)
        assertEquals(serieInitiale, cles.certificatActuel(aliasTls)!!.serialNumber)
        assertTrue(etat.derniereErreur.orEmpty().contains("simulation"))
    }

    @Test
    fun inscrireAvecQrBasculeVersTeeMaterielSiStrongBoxIndisponible() {
        val res = setup().also { it.cles.forcerTeeSansStrongBox = true }

        val etat = res.manager.inscrireAvecQr(res.qr)

        assertEquals(
            "A14 : un appareil sans StrongBox mais avec TEE matériel doit pouvoir s'inscrire (erreur : ${etat.derniereErreur})",
            PhaseProvisionnement.INSCRIT,
            etat.phase,
        )
        assertEquals(1, res.service.appelsInscrire)
        assertEquals(NiveauMaterielCle.TEE_MATERIEL, res.service.niveauxRecus[aliasTls])
        assertEquals(NiveauMaterielCle.TEE_MATERIEL, etat.cles[aliasTls]?.niveauMateriel)
        assertFalse(etat.cles[aliasTls]!!.strongBox)
    }

    @Test
    fun zoneExigeantStrongBoxRefuseTeeMaterielEnvoyeALInscription() {
        val (_, service, cles, _, manager, qr) = setup()
        cles.forcerTeeSansStrongBox = true
        service.exigerStrongBox = true

        val etat = manager.inscrireAvecQr(qr)

        assertEquals(PhaseProvisionnement.ERREUR, etat.phase)
        assertEquals(1, service.appelsInscrire)
        assertEquals(NiveauMaterielCle.TEE_MATERIEL, service.niveauxRecus[aliasTls])
        assertTrue(etat.derniereErreur.orEmpty().contains("STRONGBOX_REQUIS"))
    }

    @Test
    fun refuseCleLogicielleSansContacterService() {
        val (_, service, cles, _, manager, qr) = setup()
        cles.forcerCleLogicielle = true

        val etat = manager.inscrireAvecQr(qr)

        assertEquals(PhaseProvisionnement.ERREUR, etat.phase)
        assertEquals(0, service.appelsInscrire)
        assertTrue(etat.derniereErreur.orEmpty().contains("logicielle"))
    }
}
