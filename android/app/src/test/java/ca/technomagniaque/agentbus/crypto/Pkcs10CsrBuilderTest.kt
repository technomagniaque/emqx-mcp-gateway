package ca.technomagniaque.agentbus.crypto

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeTrue
import org.junit.Test
import java.io.File
import java.security.KeyPairGenerator
import java.security.Signature
import java.security.spec.ECGenParameterSpec

class Pkcs10CsrBuilderTest {

    private fun csr(name: String): String {
        val kp = KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec("secp256r1")) }.generateKeyPair()
        val sig = Signature.getInstance("SHA256withECDSA").apply { initSign(kp.private) }
        return Pkcs10CsrBuilder.toPem(Pkcs10CsrBuilder.buildDer(name, kp.public, sig))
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
        val pem = csr("agent-pixel11pro")
        assertTrue(pem.startsWith("-----BEGIN CERTIFICATE REQUEST-----\n"))
        assertTrue(pem.endsWith("-----END CERTIFICATE REQUEST-----\n"))
    }

    /** Mêmes contrôles que `homelab-ca sign-csr` : signature, P-256, sujet exact. */
    @Test
    fun accepteeParLesControlesDeHomelabCa() {
        assumeTrue("openssl absent", opensslPresent())
        for (name in listOf("agent-pixel11pro", "agent-pixel11pro-ordres")) {
            val pem = csr(name)
            assertEquals(0, openssl("req", "-noout", "-verify", input = pem).first)
            assertTrue(openssl("req", "-noout", "-text", input = pem).second.contains("ASN1 OID: prime256v1"))
            val subject = openssl("req", "-noout", "-subject", "-nameopt", "RFC2253", input = pem).second.trim()
            assertEquals("subject=O=Homelab,CN=$name", subject)
            File("build/csr-test").apply { mkdirs() }.resolve("$name.csr").writeText(pem)
        }
    }

    /** CSR de la clé TLS : sujet `CN=agent-pixel11pro, O=Homelab` (le CN reste celui du compte du bus). */
    @Test
    fun csrDeLaCleTlsAuCnDuCompte() {
        assumeTrue("openssl absent", opensslPresent())
        val pem = csr(KeyAliases.commonName(KeyAliases.TLS))
        assertEquals(0, openssl("req", "-noout", "-verify", input = pem).first)
        val subject = openssl("req", "-noout", "-subject", "-nameopt", "RFC2253", input = pem).second.trim()
        assertEquals("subject=O=Homelab,CN=agent-pixel11pro", subject)
    }

    @Test(expected = IllegalArgumentException::class)
    fun refuseUnNomInvalide() {
        csr("agent pixel/../x")
    }
}
