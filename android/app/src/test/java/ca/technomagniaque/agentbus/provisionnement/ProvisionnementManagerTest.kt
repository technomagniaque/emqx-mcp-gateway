package ca.technomagniaque.agentbus.provisionnement

import ca.technomagniaque.agentbus.crypto.EnrolementFormat
import ca.technomagniaque.agentbus.crypto.KeyAliases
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

/**
 * Tests JVM complets de l'orchestration d'inscription sans `adb` (E3) :
 * - inscription initiale bout-en-bout via QR code + StrongBox + attestation + CSR PKCS#10 + AC épinglée ;
 * - refus des entrées et réponses hostiles (code expiré/réutilisé, mauvaise AC, AC non-CA, mauvaise clé, CN, expiré, réseau) ;
 * - renouvellement automatique avec horloge injectable et rotation d'une clé d'ordres invalidée.
 */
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

    private class FauxFournisseurCles : FournisseurClesInscription {
        private val pkiAttest = TestPki("Faux StrongBox Attestation Root")
        val cles = linkedMapOf<String, KeyPair>()
        val defis = linkedMapOf<String, ByteArray>()
        val chaines = linkedMapOf<String, Array<X509Certificate>>()
        val invalidees = mutableSetOf<String>()
        var forcerNonStrongBox = false
        var forcerRsa: String? = null

        override fun existe(alias: String): Boolean = cles.containsKey(alias)
        override fun estInvalidee(alias: String): Boolean = invalidees.contains(alias)

        override fun aliasOrdresCourant(): String =
            cles.keys.filter { KeyAliases.isOrdres(it) }.maxByOrNull { KeyAliases.generationOrdres(it) ?: 0 }
                ?: KeyAliases.ORDRES

        override fun prochaineGenerationOrdres(): String =
            KeyAliases.ordresGeneration((KeyAliases.generationOrdres(aliasOrdresCourant()) ?: 1) + 1)

        override fun assurerCleStrongBox(alias: String, defi: ByteArray) {
            if (forcerNonStrongBox) throw IllegalStateException("StrongBox indisponible (simulation)")
            if (!cles.containsKey(alias)) {
                val kp = if (forcerRsa == alias) {
                    KeyPairGenerator.getInstance("RSA").apply { initialize(2048) }.generateKeyPair()
                } else {
                    TestPki.ecKeyPair()
                }
                cles[alias] = kp
                defis[alias] = defi.copyOf()
            }
        }

        override fun estStrongBox(alias: String): Boolean = !forcerNonStrongBox && cles.containsKey(alias)

        override fun construireCsrPem(alias: String): String {
            val kp = cles.getValue(alias)
            val sig = Signature.getInstance("SHA256withECDSA").apply { initSign(kp.private) }
            val der = Pkcs10CsrBuilder.buildDer(KeyAliases.commonName(alias), kp.public, sig)
            return Pkcs10CsrBuilder.toPem(der)
        }

        override fun chaineAttestationPem(alias: String): String {
            val cert = pkiAttest.client(KeyAliases.commonName(alias)).certificate
            return EnrolementFormat.toPem(listOf(cert, pkiAttest.caCert))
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

    // Ancré à Instant.now() pour rester dans la fenêtre de validité 24 h de TestPki.caCert.
    private val now = Instant.now().truncatedTo(ChronoUnit.SECONDS)
    private val codeUnique = "ENROL-UNIQUE-2026-XYZ-0001"

    private fun setup(
        validite: Duration = Duration.ofHours(12),
        marge: Duration = Duration.ofHours(3),
    ): ContexteTest {
        val horloge = HorlogeMutable(now)
        val service = FauxServiceInscription(clock = horloge, validiteCertificat = validite)
        service.ajouterCode(codeUnique, now.plus(Duration.ofHours(1)))
        val cles = FauxFournisseurCles()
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
        assertTrue(cles.estCertifiee(KeyAliases.TLS, service.pki.caCert))
        assertTrue(cles.estCertifiee(KeyAliases.ORDRES, service.pki.caCert))
        assertTrue("défi >= 16 octets transmis à TLS", cles.defis.getValue(KeyAliases.TLS).size >= 16)
        assertTrue("défi >= 16 octets transmis à ordres", cles.defis.getValue(KeyAliases.ORDRES).size >= 16)
        assertEquals(now.plus(Duration.ofHours(9)), planif.planifies[KeyAliases.TLS])
        assertEquals(now.plus(Duration.ofHours(9)), planif.planifies[KeyAliases.ORDRES])
        assertFalse("le code ne doit jamais fuiter dans l'état", etat.toString().contains(codeUnique))
        assertFalse("le code ne doit jamais fuiter dans le message", etat.message.contains(codeUnique))

        // Seconde tentative avec le même QR code à usage unique : refusée.
        val etat2 = manager.inscrireAvecQr(qr)
        assertEquals(PhaseProvisionnement.ERREUR, etat2.phase)
        assertTrue("CODE_DEJA_UTILISE attendu, reçu ${etat2.derniereErreur}",
            etat2.derniereErreur.orEmpty().contains("CODE_DEJA_UTILISE"))
    }

    @Test
    fun refuseQrExpireAvantToutAppelReseau() {
        val (horloge, service, _, _, manager, qr) = setup()
        horloge.avancer(Duration.ofHours(2))

        val etat = manager.inscrireAvecQr(qr)

        assertEquals(PhaseProvisionnement.ERREUR, etat.phase)
        assertEquals("aucun appel réseau attendu pour un QR expiré", 0, service.appelsDefi)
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
            assertTrue("panne $panne : aucune chaîne importée", cles.chaines.isEmpty())
            assertTrue("panne $panne : aucun renouvellement planifié", planif.planifies.isEmpty())
        }
    }

    @Test
    fun refuseCleRsaSansContacterService() {
        val (_, service, cles, _, manager, qr) = setup()
        cles.forcerRsa = KeyAliases.TLS

        val etat = manager.inscrireAvecQr(qr)

        assertEquals(PhaseProvisionnement.ERREUR, etat.phase)
        assertEquals(0, service.appelsInscrire)
        assertTrue("refus RSA attendu, reçu : ${etat.derniereErreur}", etat.derniereErreur.orEmpty().contains("ECDSA"))
    }

    @Test
    fun renouvellementAutomatiqueAvecHorlogeInjectable() {
        val (horloge, service, cles, planif, manager, qr) = setup(
            validite = Duration.ofHours(12),
            marge = Duration.ofHours(3),
        )
        assertEquals(PhaseProvisionnement.INSCRIT, manager.inscrireAvecQr(qr).phase)
        val serieInitiale = cles.certificatActuel(KeyAliases.TLS)!!.serialNumber

        // 4 heures plus tard (reste 8 h > marge 3 h) : aucun renouvellement.
        horloge.avancer(Duration.ofHours(4))
        val etatTot = manager.verifierEtRenouvelerSiNecessaire(qr.caSha256)
        assertEquals(PhaseProvisionnement.INSCRIT, etatTot.phase)
        assertEquals(0, service.appelsRenouveler)
        assertEquals(serieInitiale, cles.certificatActuel(KeyAliases.TLS)!!.serialNumber)

        // 6 heures plus tard (total 10 h, reste 2 h <= marge 3 h) : renouvellement déclenché !
        horloge.avancer(Duration.ofHours(6))
        val etatRenouvele = manager.verifierEtRenouvelerSiNecessaire(qr.caSha256)
        assertEquals("erreur inattendue : ${etatRenouvele.derniereErreur}", PhaseProvisionnement.INSCRIT, etatRenouvele.phase)
        assertEquals(2, service.appelsRenouveler)
        val nouvelleSerie = cles.certificatActuel(KeyAliases.TLS)!!.serialNumber
        assertFalse("le certificat doit avoir été renouvelé", serieInitiale == nouvelleSerie)
        assertEquals(horloge.instant.plus(Duration.ofHours(9)), planif.planifies[KeyAliases.TLS])
    }

    @Test
    fun certificatDejaExpireDemandeUnNouveauQrSansTenterMtls() {
        val (horloge, service, _, _, manager, qr) = setup(validite = Duration.ofHours(12))
        assertEquals(PhaseProvisionnement.INSCRIT, manager.inscrireAvecQr(qr).phase)

        horloge.avancer(Duration.ofHours(13))
        val etat = manager.verifierEtRenouvelerSiNecessaire(qr.caSha256)

        assertEquals(PhaseProvisionnement.REINSCRIPTION_REQUISE, etat.phase)
        assertEquals(0, service.appelsRenouveler)
        assertEquals(StatutCle.EXPIRE, etat.cles[KeyAliases.TLS]?.statut)
    }

    @Test
    fun rotationCleOrdresInvalideeGardeLAncienneCle() {
        val (_, service, cles, _, manager, qr) = setup()
        assertEquals(PhaseProvisionnement.INSCRIT, manager.inscrireAvecQr(qr).phase)
        // Simule l'ajout d'une biométrie qui invalide agent-pixel11pro-ordres.
        cles.invalidees += KeyAliases.ORDRES
        val code2 = "ENROL-UNIQUE-2026-ROT-0002"
        service.ajouterCode(code2, now.plus(Duration.ofHours(1)))
        val qr2 = qr.copy(code = code2)

        val etat = manager.inscrireAvecQr(qr2)

        assertEquals(PhaseProvisionnement.INSCRIT, etat.phase)
        assertTrue("l'ancienne clé doit être conservée", cles.existe(KeyAliases.ORDRES))
        val gen2 = KeyAliases.ordresGeneration(2)
        assertTrue("nouvelle génération $gen2 attendue", cles.estCertifiee(gen2, service.pki.caCert))
        assertNotNull(etat.cles[gen2])
    }

    @Test
    fun erreurReseauPendantRenouvellementGardeCertificatValide() {
        val (horloge, service, cles, _, manager, qr) = setup(
            validite = Duration.ofHours(12),
            marge = Duration.ofHours(3),
        )
        assertEquals(PhaseProvisionnement.INSCRIT, manager.inscrireAvecQr(qr).phase)
        val serieInitiale = cles.certificatActuel(KeyAliases.TLS)!!.serialNumber

        horloge.avancer(Duration.ofHours(10))
        service.panne = FauxServiceInscription.PanneHostile.ERREUR_RESEAU
        val etat = manager.verifierEtRenouvelerSiNecessaire(qr.caSha256)

        assertEquals(PhaseProvisionnement.ERREUR, etat.phase)
        assertEquals(serieInitiale, cles.certificatActuel(KeyAliases.TLS)!!.serialNumber)
        assertTrue(etat.derniereErreur.orEmpty().contains("simulation"))
    }
}
