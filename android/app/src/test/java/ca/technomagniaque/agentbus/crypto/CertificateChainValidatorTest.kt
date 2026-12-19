package ca.technomagniaque.agentbus.crypto

import ca.technomagniaque.agentbus.crypto.CertificateChainValidator.InvalidCertificateException
import org.junit.Assert.assertEquals
import org.junit.Assert.assertSame
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import java.io.File
import java.security.KeyPairGenerator
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.time.Instant
import java.util.Date

/** Certificats réellement signés par le CT 100 le 2026-12-09 pour les deux clés StrongBox du Pixel. */
class CertificateChainValidatorTest {
    private val ca = CertificateFactory.getInstance("X.509")
        .generateCertificate(File("src/main/res/raw/homelab_ca.crt").inputStream()) as X509Certificate
    private fun pem(name: String) = File("src/test/resources/certs/$name.crt").readBytes()
    private val transport = CertificateChainValidator.parsePem(pem("agent-pixel11pro"))
    private val ordres = CertificateChainValidator.parsePem(pem("agent-pixel11pro-ordres"))
    private val now = Date.from(Instant.parse("2026-12-10T00:00:00Z"))

    private fun expectInvalid(fragment: String, block: () -> Unit) {
        try { block(); fail("refus attendu : $fragment") } catch (e: InvalidCertificateException) {
            assertTrue("message « ${e.message} » sans « $fragment »", e.message!!.contains(fragment))
        }
    }

    @Test
    fun chaineValidePourLesDeuxCles() {
        val chain = CertificateChainValidator.validate("agent-pixel11pro", transport, ca, transport.publicKey, now)
        assertEquals(2, chain.size); assertSame(transport, chain[0]); assertSame(ca, chain[1])
        CertificateChainValidator.validate("agent-pixel11pro-ordres", ordres, ca, ordres.publicKey, now)
    }

    @Test
    fun refuseUneClePubliqueDifferente() = expectInvalid("ne correspond pas") {
        CertificateChainValidator.validate("agent-pixel11pro", transport, ca, ordres.publicKey, now)
    }

    @Test
    fun refuseUnMauvaisAlias() = expectInvalid("sujet") {
        CertificateChainValidator.validate("agent-pixel11pro", ordres, ca, ordres.publicKey, now)
    }

    @Test
    fun refuseHorsValidite() = expectInvalid("validité") {
        CertificateChainValidator.validate("agent-pixel11pro", transport, ca, transport.publicKey,
            Date.from(Instant.parse("2030-01-01T00:00:00Z")))
    }

    @Test
    fun refuseUneAutreAc() = expectInvalid("non signé") {
        // la feuille comme « AC » : signature invalide
        CertificateChainValidator.validate("agent-pixel11pro", transport, ordres, transport.publicKey, now)
    }

    @Test
    fun refusePlusieursCertificats() = expectInvalid("un seul") {
        CertificateChainValidator.parsePem(pem("agent-pixel11pro") + pem("agent-pixel11pro-ordres"))
    }

    @Test
    fun clesP256() {
        val kpg = KeyPairGenerator.getInstance("EC").apply { initialize(256) }
        assertEquals(kpg.generateKeyPair().public.algorithm, transport.publicKey.algorithm)
    }
}
