package ca.technomagniaque.agentbus.provisionnement

import ca.technomagniaque.agentbus.tls.TestPki
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import java.time.Instant

/**
 * Tests JVM du format JSON versionné v1 du QR code d'inscription (E3),
 * incluant les cas IPv6, les entrées hostiles et le masquage du code à usage unique.
 */
class QrInscriptionTest {

    private val pki = TestPki("Zone Test QR CA", "Zone Test")
    private val caHex = QrInscription.sha256Certificat(pki.caCert)
    private val sampleCode = "CODE-UNIQUE-TEST-9876543210"
    private val sampleExpire = Instant.parse("2026-12-20T01:00:00Z")

    private fun json(
        v: String = "1",
        service: String = "https://inscription.example:8443",
        caSha256: String = caHex,
        code: String = sampleCode,
        expire: String = "2026-12-20T01:00:00Z",
    ): String = """{"v":$v,"service":"$service","ca_sha256":"$caSha256","code":"$code","expire":"$expire"}"""

    @Test
    fun parseValideEtAllerRetourJsonDnsIpv4Ipv6() {
        val urls = listOf(
            "https://inscription.example:8443",
            "https://inscription.example/api/v1/inscription",
            "https://192.0.2.10:8443",
            "https://[2001:db8::10]:8443",
            "https://[2001:db8::10]/enroll",
        )
        for (url in urls) {
            val qr = QrInscription.parse(json(service = url, caSha256 = caHex.uppercase()))
            assertEquals(1, qr.version)
            assertEquals(url, qr.serviceUrl)
            assertEquals(caHex, qr.caSha256)
            assertEquals(sampleCode, qr.code)
            assertEquals(sampleExpire, qr.expire)
            val reparsed = QrInscription.parse(qr.toJson())
            assertEquals(qr, reparsed)
        }
    }

    @Test
    fun refuseVersionInconnueOuChampsManquantsOuTropGrand() {
        assertThrows(IllegalArgumentException::class.java) { QrInscription.parse(json(v = "2")) }
        assertThrows(IllegalArgumentException::class.java) { QrInscription.parse(json(v = "\"1\"")) }
        assertThrows(IllegalArgumentException::class.java) {
            QrInscription.parse("""{"v":1,"service":"https://a.example","ca_sha256":"$caHex","expire":"2026-12-20T01:00:00Z"}""")
        }
        assertThrows(IllegalArgumentException::class.java) {
            QrInscription.parse(json(service = "https://a.example/" + "x".repeat(QrInscription.MAX_JSON_BYTES)))
        }
        assertThrows(IllegalArgumentException::class.java) {
            QrInscription.parse("pas du json")
        }
    }

    @Test
    fun refuseUrlNonHttpsOuHostile() {
        val badUrls = listOf(
            "http://inscription.example:8443",
            "ftp://inscription.example",
            "https://user:pass@inscription.example:8443",
            "https://inscription.example:8443?foo=bar",
            "https://inscription.example:8443#frag",
            "https://inscription.example:0",
            "https://inscription.example:70000",
            "https://[2001:db8::1",
            "https://inscription.example/../admin",
            "https://",
        )
        for (url in badUrls) {
            assertThrows("URL devait être refusée : $url", IllegalArgumentException::class.java) {
                QrInscription.parse(json(service = url))
            }
        }
    }

    @Test
    fun refuseEmpreinteCaInvalideCodeFaibleOuDateInvalide() {
        assertThrows(IllegalArgumentException::class.java) { QrInscription.parse(json(caSha256 = "abcd")) }
        assertThrows(IllegalArgumentException::class.java) { QrInscription.parse(json(caSha256 = "g".repeat(64))) }
        assertThrows(IllegalArgumentException::class.java) { QrInscription.parse(json(code = "court")) }
        assertThrows(IllegalArgumentException::class.java) { QrInscription.parse(json(code = "code avec espace 123456")) }
        assertThrows(IllegalArgumentException::class.java) { QrInscription.parse(json(code = "code\\ninject1234567890")) }
        assertThrows(IllegalArgumentException::class.java) { QrInscription.parse(json(expire = "2026-12-20 01:00:00")) }
        assertThrows(IllegalArgumentException::class.java) { QrInscription.parse(json(expire = "demain")) }
    }

    @Test
    fun verifieExpirationEtEmpreinteCaEtMasqueLeCode() {
        val qr = QrInscription.parse(json())
        assertFalse(qr.isExpired(sampleExpire.minusSeconds(1)))
        assertTrue(qr.isExpired(sampleExpire))
        assertTrue(qr.isExpired(sampleExpire.plusSeconds(1)))

        assertTrue(qr.correspondAc(pki.caCert))
        assertFalse(qr.correspondAc(TestPki("Autre AC").caCert))

        val texte = qr.toString()
        assertFalse("le code ne doit jamais apparaître dans toString()", texte.contains(sampleCode))
        assertTrue("le masquage explicite est attendu", texte.contains("***REMOVED***"))
    }
}
