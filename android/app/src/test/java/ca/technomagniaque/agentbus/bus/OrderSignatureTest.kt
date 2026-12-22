package ca.technomagniaque.agentbus.bus

import ca.technomagniaque.agentbus.bus.TestVectors.obj
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.security.KeyPairGenerator
import java.security.Signature
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.security.spec.ECGenParameterSpec
import java.time.Instant

class OrderSignatureTest {

    /** Signature réelle produite par `SignataireMessages.signer()` (clé jetable, détruite après usage). */
    @Test
    fun verifieUneSignatureFaiteParPython() {
        val v = obj(TestVectors.load("signature-python.json"))
        val payload = obj(v["payload"])
        val bloc = obj(v["signature"])
        val cert = CertificateFactory.getInstance("X.509")
            .generateCertificate((bloc["cert_pem"] as String).byteInputStream()) as X509Certificate
        assertEquals(v["cert_sha256"], OrderSignature.certSha256(cert))
        assertEquals(java.math.BigInteger.ONE, bloc["v"])
        assertTrue(OrderSignature.verifierSignature(payload, bloc, cert.publicKey, OrderSignature.certSha256(cert)))
        // un seul caractère changé → signature refusée
        val modifie = LinkedHashMap(payload).apply { put("text", "Ordre « test » — e") }
        assertFalse(OrderSignature.verifierSignature(modifie, bloc, cert.publicKey, OrderSignature.certSha256(cert)))
    }

    @Test
    fun signeEtVerifieAvecUneCleP256() {
        val kp = KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec("secp256r1")) }.generateKeyPair()
        val (_, payload) = BusProtocol.buildMessage(
            Address("agent", "tel-1.example", "x1"), "controleur@coord.example", "Bonjour", now = Instant.parse("2026-12-09T02:00:00Z"), id = "z1",
        )
        val empreinte = "ab".repeat(32)
        val expires = OrderSignature.isoUtc(Instant.parse("2026-12-09T02:10:00Z"))
        val sig = Signature.getInstance("SHA256withECDSA").apply { initSign(kp.private) }
        sig.update(OrderSignature.chaineSignee(payload, expires, empreinte).toByteArray())
        val bloc = mapOf("expires_at" to expires, "signature" to java.util.Base64.getEncoder().encodeToString(sig.sign()))
        assertTrue(OrderSignature.verifierSignature(payload, bloc, kp.public, empreinte))
        assertEquals("2026-12-09T02:10:00+00:00", expires)
    }
}
