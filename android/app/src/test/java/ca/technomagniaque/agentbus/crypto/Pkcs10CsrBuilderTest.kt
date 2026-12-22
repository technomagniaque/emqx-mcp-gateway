package ca.technomagniaque.agentbus.crypto

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeTrue
import org.junit.Test
import java.security.KeyPairGenerator
import java.security.Signature
import java.security.spec.ECGenParameterSpec

class Pkcs10CsrBuilderTest {

    private fun csr(name: String, org: String? = null): String {
        val kp = KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec("secp256r1")) }.generateKeyPair()
        val sig = Signature.getInstance("SHA256withECDSA").apply { initSign(kp.private) }
        return Pkcs10CsrBuilder.toPem(Pkcs10CsrBuilder.buildDer(name, kp.public, sig, org))
    }

    private fun openssl(vararg args: String, input: String): Pair<Int, String> {
        val p = ProcessBuilder(listOf("openssl", *args)).redirectErrorStream(true).start()
        p.outputStream.use { it.write(input.toByteArray()) }
        val out = p.inputStream.readBytes().toString(Charsets.UTF_8)
        return p.waitFor() to out
    }

    private fun opensslPresent() = try {
        ProcessBuilder("openssl", "version").start().waitFor() == 0
    } catch (_: Exception) { false }

    @Test
    fun pemBienForme() {
        val pem = csr("telephone-test")
        assertTrue(pem.startsWith("-----BEGIN CERTIFICATE REQUEST-----\n"))
        assertTrue(pem.endsWith("-----END CERTIFICATE REQUEST-----\n"))
    }

    @Test
    fun csrNeutreAvecEtSansOrganisationVerifieeParOpenSsl() {
        assumeTrue("openssl absent", opensslPresent())
        val pemSansOrg = csr("telephone-test")
        assertEquals(0, openssl("req", "-noout", "-verify", input = pemSansOrg).first)
        assertTrue(openssl("req", "-noout", "-text", input = pemSansOrg).second.contains("ASN1 OID: prime256v1"))
        val subjSansOrg = openssl("req", "-noout", "-subject", "-nameopt", "RFC2253", input = pemSansOrg).second.trim()
        assertEquals("subject=CN=telephone-test", subjSansOrg)

        val pemAvecOrg = csr("telephone-test", "Organisation Exemple")
        assertEquals(0, openssl("req", "-noout", "-verify", input = pemAvecOrg).first)
        val subjAvecOrg = openssl("req", "-noout", "-subject", "-nameopt", "RFC2253", input = pemAvecOrg).second.trim()
        assertEquals("subject=O=Organisation Exemple,CN=telephone-test", subjAvecOrg)
    }

    @Test(expected = IllegalArgumentException::class)
    fun refuseUnNomInvalide() {
        csr("telephone/../x")
    }
}
