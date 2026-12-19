package ca.technomagniaque.agentbus.crypto

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import java.io.File
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.time.Instant
import java.util.Date

/** Option A′ : nouvelle clé `agent-pixel11pro-tls`, certificat au CN du compte du bus `agent-pixel11pro`. */
class KeyAliasesTest {

    @Test
    fun cnDesCles() {
        assertEquals("agent-pixel11pro", KeyAliases.commonName(KeyAliases.TLS))
        assertEquals("agent-pixel11pro", KeyAliases.commonName(KeyAliases.TRANSPORT_PHASE1))
        assertEquals("agent-pixel11pro-ordres", KeyAliases.commonName(KeyAliases.ORDRES))
        assertEquals("agent-pixel11pro-tls", KeystoreManager.ALIAS_TLS)
    }

    /** Rotation de la clé d'ordres : générations successives, même CN pour toutes. */
    @Test
    fun generationsDeLaCleDOrdres() {
        assertEquals("agent-pixel11pro-ordres", KeyAliases.ordresGeneration(1))
        assertEquals("agent-pixel11pro-ordres-2", KeyAliases.ordresGeneration(2))
        assertEquals(1, KeyAliases.generationOrdres("agent-pixel11pro-ordres"))
        assertEquals(3, KeyAliases.generationOrdres("agent-pixel11pro-ordres-3"))
        assertEquals(null, KeyAliases.generationOrdres("agent-pixel11pro-ordres-1"))
        assertEquals(null, KeyAliases.generationOrdres("agent-pixel11pro-ordres-x"))
        assertEquals(null, KeyAliases.generationOrdres("agent-pixel11pro-tls"))
        assertEquals("agent-pixel11pro-ordres", KeyAliases.commonName("agent-pixel11pro-ordres-2"))
        assertTrue(KeyAliases.isOrdres("agent-pixel11pro-ordres-12"))
    }

    @Test(expected = IllegalArgumentException::class)
    fun aliasInconnu() {
        KeyAliases.commonName("autre")
    }

    /** Un certificat `CN=agent-pixel11pro, O=Homelab` signé par homelab-ca est accepté pour la clé TLS. */
    @Test
    fun certificatDuCompteAcceptePourLaCleTls() {
        val ca = CertificateFactory.getInstance("X.509")
            .generateCertificate(File("src/main/res/raw/homelab_ca.crt").inputStream()) as X509Certificate
        val leaf = CertificateChainValidator.parsePem(File("src/test/resources/certs/agent-pixel11pro.crt").readBytes())
        val now = Date.from(Instant.parse("2026-12-10T00:00:00Z"))
        val chain = CertificateChainValidator.validate(
            KeyAliases.TLS, leaf, ca, leaf.publicKey, now, commonName = KeyAliases.commonName(KeyAliases.TLS),
        )
        assertEquals(2, chain.size)
        // Sans le CN du compte, le sujet est refusé (pas de certificat « CN=agent-pixel11pro-tls »).
        try {
            CertificateChainValidator.validate(KeyAliases.TLS, leaf, ca, leaf.publicKey, now)
            fail("sujet refusé attendu")
        } catch (e: CertificateChainValidator.InvalidCertificateException) {
            assertTrue(e.message!!.contains("CN=agent-pixel11pro-tls"))
        }
    }
}
