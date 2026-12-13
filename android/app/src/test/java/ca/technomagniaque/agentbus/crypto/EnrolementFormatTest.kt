package ca.technomagniaque.agentbus.crypto

import ca.technomagniaque.agentbus.tls.TestPki
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Test
import java.io.ByteArrayInputStream
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate

class EnrolementFormatTest {

    @Test
    fun motDePasseSansFinDeLigne() {
        assertArrayEquals("phrase de passe é".toCharArray(),
            EnrolementFormat.password("phrase de passe é\n".toByteArray(Charsets.UTF_8)))
        assertArrayEquals("abc".toCharArray(), EnrolementFormat.password("abc\r\n\n".toByteArray()))
        assertArrayEquals("abc".toCharArray(), EnrolementFormat.password("abc".toByteArray()))
    }

    @Test
    fun motDePasseRefuse() {
        assertThrows(IllegalArgumentException::class.java) { EnrolementFormat.password("\n".toByteArray()) }
        assertThrows(IllegalArgumentException::class.java) { EnrolementFormat.password(ByteArray(0)) }
        assertThrows(IllegalArgumentException::class.java) { EnrolementFormat.password("a\nb".toByteArray()) }
    }

    @Test
    fun chainePemRelue() {
        val pki = TestPki()
        val chain = listOf(pki.client("agent-pixel11pro").certificate, pki.caCert)
        val pem = EnrolementFormat.toPem(chain)
        val relue = CertificateFactory.getInstance("X.509")
            .generateCertificates(ByteArrayInputStream(pem.toByteArray())).map { it as X509Certificate }
        assertEquals(chain, relue)
        assertEquals(2, Regex("BEGIN CERTIFICATE").findAll(pem).count())
    }
}
