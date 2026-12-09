package ca.technomagniaque.agentbus.crypto

import java.io.ByteArrayOutputStream
import java.security.PublicKey
import java.security.Signature
import java.util.Base64

/**
 * Demande de certificat PKCS#10 (RFC 2986) écrite à la main en DER, pour une clé ECDSA P-256 qui ne
 * quitte jamais l'Android Keystore : on ne fournit que la clé publique et une [Signature] déjà
 * initialisée avec la clé privée (`SHA256withECDSA`).
 *
 * Sujet : `CN=<nom>, O=Homelab` dans l'ordre DER CN puis O, comme
 * `openssl req -subj "/CN=<nom>/O=Homelab"` (ce que vérifie `homelab-ca sign-csr`).
 */
object Pkcs10CsrBuilder {
    private val OID_CN = byteArrayOf(0x55, 0x04, 0x03)
    private val OID_O = byteArrayOf(0x55, 0x04, 0x0A)
    private val OID_ECDSA_SHA256 =
        byteArrayOf(0x2A, 0x86.toByte(), 0x48, 0xCE.toByte(), 0x3D, 0x04, 0x03, 0x02)
    private val NAME_RE = Regex("^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$")

    /** Partie signée de la demande (`CertificationRequestInfo`). */
    fun certificationRequestInfo(commonName: String, publicKey: PublicKey): ByteArray {
        require(NAME_RE.matches(commonName)) { "nom de certificat invalide : '$commonName'" }
        require(publicKey.algorithm == "EC") { "clé ECDSA requise (pas de RSA)" }
        val subject = seq(
            set(seq(tlv(0x06, OID_CN), tlv(0x0C, commonName.toByteArray(Charsets.UTF_8)))),
            set(seq(tlv(0x06, OID_O), tlv(0x0C, "Homelab".toByteArray(Charsets.UTF_8)))),
        )
        return seq(
            tlv(0x02, byteArrayOf(0)),        // version v1 (0)
            subject,
            publicKey.encoded,                // SubjectPublicKeyInfo (X.509)
            tlv(0xA0, ByteArray(0)),          // attributes [0] : vide
        )
    }

    /** Demande complète en DER ; [signer] reçoit la partie à signer et rend la signature ECDSA DER. */
    fun buildDer(commonName: String, publicKey: PublicKey, signer: (ByteArray) -> ByteArray): ByteArray {
        val info = certificationRequestInfo(commonName, publicKey)
        val sig = signer(info)
        return seq(info, seq(tlv(0x06, OID_ECDSA_SHA256)), tlv(0x03, byteArrayOf(0) + sig))
    }

    fun buildDer(commonName: String, publicKey: PublicKey, signature: Signature): ByteArray =
        buildDer(commonName, publicKey) { info -> signature.update(info); signature.sign() }

    fun toPem(der: ByteArray): String {
        val b64 = Base64.getMimeEncoder(64, "\n".toByteArray()).encodeToString(der)
        return "-----BEGIN CERTIFICATE REQUEST-----\n$b64\n-----END CERTIFICATE REQUEST-----\n"
    }

    // ------------------------------------------------------------------ DER
    private fun seq(vararg parts: ByteArray) = tlv(0x30, concat(parts))
    private fun set(vararg parts: ByteArray) = tlv(0x31, concat(parts))

    private fun concat(parts: Array<out ByteArray>): ByteArray =
        ByteArrayOutputStream().also { o -> parts.forEach { o.write(it) } }.toByteArray()

    internal fun tlv(tag: Int, value: ByteArray): ByteArray {
        val out = ByteArrayOutputStream()
        out.write(tag)
        val n = value.size
        when {
            n < 0x80 -> out.write(n)
            n < 0x100 -> { out.write(0x81); out.write(n) }
            n < 0x10000 -> { out.write(0x82); out.write(n shr 8); out.write(n and 0xFF) }
            else -> throw IllegalArgumentException("élément DER trop long")
        }
        out.write(value)
        return out.toByteArray()
    }
}
