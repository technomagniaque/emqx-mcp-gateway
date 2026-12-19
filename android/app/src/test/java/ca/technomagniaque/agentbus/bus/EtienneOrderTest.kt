package ca.technomagniaque.agentbus.bus

import ca.technomagniaque.agentbus.tls.TestPki
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import java.security.Signature
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.time.Instant

class EtienneOrderTest {
    private val me = Address("agent", "pixel11pro", "de56b4")
    private val now = Instant.parse("2026-12-11T21:00:00Z")

    private fun signer(issued: TestPki.Issued) =
        Signature.getInstance("SHA256withECDSA").apply { initSign(issued.keyPair.private) }

    @Test
    fun ordreSigneEtVerifiable() {
        val pki = TestPki()
        val cle = pki.client("agent-pixel11pro-ordres")
        val p = EtienneOrder.build(me, "claude@agy-cli/52b436", "Lance la compilation", cle.certificate, signer(cle), now, "o1")
        @Suppress("UNCHECKED_CAST") val bloc = p["signature"] as Map<String, Any?>
        val cert = CertificateFactory.getInstance("X.509")
            .generateCertificate((bloc["cert_pem"] as String).byteInputStream()) as X509Certificate
        assertEquals(cle.certificate, cert)
        assertTrue(OrderSignature.verifierSignature(p, bloc, cert.publicKey, OrderSignature.certSha256(cert)))
        // sent_at et expires_at du même instant : exactement la durée de validité (exigé par le hub)
        assertEquals("2026-12-11T21:00:00+00:00", p["sent_at"])
        assertEquals("2026-12-11T21:10:00+00:00", bloc["expires_at"])
        assertEquals("ordres-etienne", p["thread"])
        assertEquals(mapOf("nature" to "ordre_etienne"), p["data"])
        assertEquals("agent@pixel11pro/de56b4", p["from"])
    }

    @Test
    fun destinationAutreQueLeCoordinateurRefusee() {
        val pki = TestPki()
        val cle = pki.client("agent-pixel11pro-ordres")
        for (to in listOf("*", "claude@*", "claude@debian13z640eti/90a318", "*@etituxedo")) {
            assertThrows(IllegalArgumentException::class.java) {
                EtienneOrder.build(me, to, "x", cle.certificate, signer(cle), now)
            }
        }
    }

    @Test
    fun cleDeTransportRefusee() {
        val pki = TestPki()
        val cle = pki.client("agent-pixel11pro")
        assertThrows(IllegalArgumentException::class.java) {
            EtienneOrder.build(me, "claude@agy-cli", "x", cle.certificate, signer(cle), now)
        }
    }

    @Test
    fun ordreVideRefuse() {
        val pki = TestPki()
        val cle = pki.client("agent-pixel11pro-ordres")
        assertThrows(IllegalArgumentException::class.java) {
            EtienneOrder.build(me, "claude@agy-cli", "   ", cle.certificate, signer(cle), now)
        }
    }

    /**
     * Écrit un ordre signé et l'AC de test dans `build/ordre-kotlin/` : pour une
     * vérification croisée par le vrai `VerificateurMessages` Python (voir le journal de la phase 3).
     */
    @Test
    fun exportePourLaVerificationPython() {
        val pki = TestPki()
        val cle = pki.client("agent-pixel11pro-ordres")
        val p = EtienneOrder.build(me, "claude@agy-cli/52b436", "Ordre « croisé » — é", cle.certificate, signer(cle), Instant.now(), "croise1")
        val dir = File("build/ordre-kotlin").apply { mkdirs() }
        File(dir, "ordre.json").writeText(CanonicalJson.compact(p))
        File(dir, "ca.pem").writeText(OrderSignature.certPem(pki.caCert))
    }
}
