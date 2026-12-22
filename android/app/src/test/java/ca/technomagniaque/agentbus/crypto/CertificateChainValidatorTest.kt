package ca.technomagniaque.agentbus.crypto

import ca.technomagniaque.agentbus.crypto.CertificateChainValidator.InvalidCertificateException
import ca.technomagniaque.agentbus.tls.TestPki
import org.junit.Assert.assertEquals
import org.junit.Assert.assertSame
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import java.io.ByteArrayInputStream
import java.security.KeyPairGenerator
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.util.Date

class CertificateChainValidatorTest {
    private val pki = TestPki("Zone Test CA", "Zone Test")
    private val transport = pki.client("telephone-test")
    private val ordres = pki.client("telephone-test-ordres")
    private val now = Date()

    private fun expectInvalid(fragment: String, block: () -> Unit) {
        try { block(); fail("refus attendu : $fragment") } catch (e: InvalidCertificateException) {
            assertTrue("message « ${e.message} » sans « $fragment »", e.message!!.contains(fragment))
        }
    }

    @Test
    fun chaineValideEtAllerRetourPem() {
        val chain = CertificateChainValidator.validate(
            "telephone-test-tls", transport.certificate, pki.caCert, transport.keyPair.public,
            now, commonName = "telephone-test", organisationAttendue = "Zone Test",
        )
        assertEquals(2, chain.size); assertSame(transport.certificate, chain[0]); assertSame(pki.caCert, chain[1])
        CertificateChainValidator.validate(
            "telephone-test-ordres", ordres.certificate, pki.caCert, ordres.keyPair.public,
            now, commonName = "telephone-test-ordres",
        )

        val pem = CertificateChainValidator.toPem(listOf(transport.certificate, pki.caCert))
        val relue = CertificateFactory.getInstance("X.509")
            .generateCertificates(ByteArrayInputStream(pem.toByteArray())).map { it as X509Certificate }
        assertEquals(listOf(transport.certificate, pki.caCert), relue)
    }

    @Test
    fun refuseUneClePubliqueDifferente() = expectInvalid("ne correspond pas") {
        CertificateChainValidator.validate("telephone-test", transport.certificate, pki.caCert, ordres.keyPair.public, now)
    }

    @Test
    fun refuseUnMauvaisCnOuOrganisation() = expectInvalid("sujet") {
        CertificateChainValidator.validate("telephone-test", ordres.certificate, pki.caCert, ordres.keyPair.public, now)
    }

    @Test
    fun refuseHorsValidite() = expectInvalid("validité") {
        CertificateChainValidator.validate(
            "telephone-test", transport.certificate, pki.caCert, transport.keyPair.public,
            Date(System.currentTimeMillis() + 365L * 86_400_000),
        )
    }

    @Test
    fun refuseUneAutreAc() = expectInvalid("non signé") {
        CertificateChainValidator.validate("telephone-test", transport.certificate, ordres.certificate, transport.keyPair.public, now)
    }

    @Test
    fun refusePlusieursCertificats() = expectInvalid("un seul") {
        val pem = CertificateChainValidator.toPem(listOf(transport.certificate, ordres.certificate)).toByteArray(Charsets.US_ASCII)
        CertificateChainValidator.parsePem(pem)
    }

    @Test
    fun clesP256() {
        val kpg = KeyPairGenerator.getInstance("EC").apply { initialize(256) }
        assertEquals(kpg.generateKeyPair().public.algorithm, transport.certificate.publicKey.algorithm)
    }
}
