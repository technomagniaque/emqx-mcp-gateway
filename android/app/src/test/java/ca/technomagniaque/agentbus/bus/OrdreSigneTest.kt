package ca.technomagniaque.agentbus.bus

import ca.technomagniaque.agentbus.crypto.CertificateChainValidator
import ca.technomagniaque.agentbus.crypto.KeyAliases
import ca.technomagniaque.agentbus.federation.AccesPasserelle
import ca.technomagniaque.agentbus.federation.CheminLien
import ca.technomagniaque.agentbus.federation.ConfianceLocale
import ca.technomagniaque.agentbus.federation.EnveloppeMessage
import ca.technomagniaque.agentbus.federation.MaZone
import ca.technomagniaque.agentbus.federation.NiveauCriticite
import ca.technomagniaque.agentbus.federation.RattachementGroupe
import ca.technomagniaque.agentbus.federation.TypeClientZone
import ca.technomagniaque.agentbus.federation.TypeControleur
import ca.technomagniaque.agentbus.tls.TestPki
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import java.security.Signature
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.time.Instant

class OrdreSigneTest {
    private val pki = TestPki("Zone Test CA", "Zone Test")
    private val identite = "x7k2"
    private val me = Address("telephone", identite, "de56b4")
    private val now = Instant.parse("2026-12-22T21:00:00Z")

    private fun zoneTest(
        controleurAdresse: String = "controleur@coord-exemple",
        typeControleur: TypeControleur = TypeControleur.PRINCIPAL,
    ): MaZone = MaZone(
        zoneId = "zone-exemple",
        nomZone = "Zone Exemple",
        organisationId = "org-exemple",
        nomOrganisation = "Organisation Exemple",
        caPem = CertificateChainValidator.toPem(listOf(pki.caCert)),
        caSha256 = CertificateChainValidator.sha256Certificat(pki.caCert),
        identiteMachine = identite,
        cnCertificat = KeyAliases.cnTls(identite),
        serveurInscriptionUrl = "https://join.exemple.org:8443",
        typeClient = TypeClientZone.TELEPHONE,
        groupe = RattachementGroupe("groupe-a", typeControleur, controleurAdresse),
        criticite = NiveauCriticite.STANDARD,
        acces = listOf(AccesPasserelle("gw.exemple.org", 8883, CheminLien.WAN_SANS_VPN, 1)),
        inscritLe = "2026-12-22T21:00:00Z",
        confianceJson = TestPki.confianceJsonPourTest("org-exemple", "zone-exemple", controleurAdresse, "standard", pki.caCert),
    )

    private fun signer(issued: TestPki.Issued) =
        Signature.getInstance("SHA256withECDSA").apply { initSign(issued.keyPair.private) }

    @Test
    fun ordreSigneVersSonControleurEstVerifiable() {
        val zone = zoneTest("controleur@coord-exemple/52b436", TypeControleur.SOUS_CONTROLEUR)
        val cle = pki.client(KeyAliases.cnOrdres(identite))
        val p = OrdreSigne.build(me, "controleur@coord-exemple/52b436", "Vérifier l'état", zone, cle.certificate, signer(cle), now, "ordre-0001")
        assertEquals(setOf("v", "corps", "signature", "chemin"), p.keys)
        assertEquals(emptyList<Any?>(), p["chemin"])
        val corpsStr = p["corps"] as String
        val corps = CanonicalJson.parseStrictObject(corpsStr)
        assertEquals("ordre", corps["nature"])
        assertEquals("zone-exemple", corps["zone_origine"])
        assertEquals("zone-exemple", corps["zone_destination"])
        assertEquals("telephone@$identite/de56b4", corps["de"])
        assertEquals("controleur@coord-exemple/52b436", corps["vers"])
        assertEquals("2026-12-22T21:00:00Z", corps["emis"])
        assertEquals("2026-12-22T21:10:00Z", corps["expire"])
        assertEquals(null, corps["donnees"])
        @Suppress("UNCHECKED_CAST") val bloc = p["signature"] as Map<String, Any?>
        val cert = CertificateFactory.getInstance("X.509")
            .generateCertificate((bloc["cert_pem"] as String).byteInputStream()) as X509Certificate
        assertEquals(cle.certificate, cert)
        val sigBytes = java.util.Base64.getDecoder().decode(bloc["sig"] as String)
        ConfianceLocale.verifierSignatureEcdsa(cert.publicKey, sigBytes, EnveloppeMessage.octetsMessage(corpsStr))
    }

    @Test
    fun destinationAutreQueSonControleurRefusee() {
        val zone = zoneTest("controleur@coord-exemple")
        val cle = pki.client(KeyAliases.cnOrdres(identite))
        for (to in listOf("*", "controleur@*", "controleur@autre-coord", "agent@coord-exemple", "*@autre")) {
            assertThrows(IllegalArgumentException::class.java) {
                OrdreSigne.build(me, to, "Action", zone, cle.certificate, signer(cle), now)
            }
        }
    }

    @Test
    fun cleTlsOuOrdreVideRefuses() {
        val zone = zoneTest()
        val cleTls = pki.client(KeyAliases.cnTls(identite))
        assertThrows(IllegalArgumentException::class.java) {
            OrdreSigne.build(me, "controleur@coord-exemple", "Action", zone, cleTls.certificate, signer(cleTls), now)
        }
        val cleOrdres = pki.client(KeyAliases.cnOrdres(identite))
        assertThrows(IllegalArgumentException::class.java) {
            OrdreSigne.build(me, "controleur@coord-exemple", "   ", zone, cleOrdres.certificate, signer(cleOrdres), now)
        }
    }

    @Test
    fun demandeEmpreinteIndiqueCoupureEtLongueurTotaleSiOrdreDepasseLimite() {
        val court = "Vérifier l'état des sauvegardes"
        assertEquals(court, OrdreSigne.descriptionConfirmation(court, limite = 200))

        val longOrdre = "a".repeat(250)
        val desc = OrdreSigne.descriptionConfirmation(longOrdre, limite = 200)
        assertTrue("A25 : la description doit indiquer que l'ordre est coupé : $desc", desc.contains("coup", ignoreCase = true))
        assertTrue("A25 : la description doit indiquer la longueur totale (250) : $desc", desc.contains("250"))
    }
}
