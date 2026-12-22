package ca.technomagniaque.agentbus.bus

import java.security.MessageDigest
import java.security.PublicKey
import java.security.Signature
import java.security.cert.X509Certificate
import java.time.Instant
import java.time.ZoneOffset
import java.time.format.DateTimeFormatter
import java.util.Base64

/**
 * Signature des messages : format **exact** de `agent-bus/src/mqtt_agent_bus/signature_ordres.py`.
 *
 * Chaîne signée : `mqtt-agent-bus-msg-v1|<sha256 du certificat DER>|<expires_at>|<sha256 du JSON canonique>`,
 * JSON canonique des champs [CHAMPS_SIGNES] (clés triées, séparateurs `,` `:`, UTF-8 sans échappement ASCII).
 * Signature ECDSA P-256 / SHA-256 (DER), encodée en base64 dans le bloc
 * `{"v":1,"cert_pem":…,"expires_at":…,"signature":…}`.
 */
object OrderSignature {
    const val VERSION = 1
    val CHAMPS_SIGNES = listOf("id", "from", "to", "text", "thread", "reply_to", "data", "sent_at")
    const val DUREE_VALIDITE_S = 600L
    const val TOLERANCE_HORLOGE_S = 120L

    private val ISO_UTC: DateTimeFormatter =
        DateTimeFormatter.ofPattern("yyyy-MM-dd'T'HH:mm:ss'+00:00'").withZone(ZoneOffset.UTC)

    /** `_iso()` / `datetime.isoformat(timespec="seconds")` en UTC : `2026-12-09T02:10:00+00:00`. */
    fun isoUtc(instant: Instant): String = ISO_UTC.format(instant)

    /** JSON canonique des champs signés (champ absent → `null`, comme `payload.get(k)`). */
    fun jsonCanonique(payload: Map<String, Any?>): String =
        CanonicalJson.canonical(CHAMPS_SIGNES.associateWith { payload[it] })

    fun sha256Json(payload: Map<String, Any?>): String = CanonicalJson.sha256Hex(jsonCanonique(payload))

    /** `message_canonique()` : la chaîne exacte passée à ECDSA. */
    fun chaineSignee(payload: Map<String, Any?>, expiresAt: String, certSha256: String): String =
        "mqtt-agent-bus-msg-v$VERSION|$certSha256|$expiresAt|${sha256Json(payload)}"

    fun certSha256(cert: X509Certificate): String =
        MessageDigest.getInstance("SHA-256").digest(cert.encoded).joinToString("") { "%02x".format(it) }

    fun certPem(cert: X509Certificate): String {
        val b64 = Base64.getMimeEncoder(64, "\n".toByteArray()).encodeToString(cert.encoded)
        return "-----BEGIN CERTIFICATE-----\n$b64\n-----END CERTIFICATE-----\n"
    }

    /**
     * Construit le bloc `signature` d'un message. [signature] doit être initialisée pour signer
     * (`SHA256withECDSA`) : une clé logicielle dans les tests, une clé de l'Android Keystore sur le
     * téléphone (après authentification biométrique pour la clé des ordres).
     */
    fun signer(
        payload: Map<String, Any?>,
        cert: X509Certificate,
        signature: Signature,
        now: Instant = Instant.now(),
    ): Map<String, Any?> {
        val expiresAt = isoUtc(now.plusSeconds(DUREE_VALIDITE_S))
        signature.update(chaineSignee(payload, expiresAt, certSha256(cert)).toByteArray(Charsets.UTF_8))
        return linkedMapOf(
            "v" to VERSION,
            "cert_pem" to certPem(cert),
            "expires_at" to expiresAt,
            "signature" to Base64.getEncoder().encodeToString(signature.sign()),
        )
    }

    /** Vérifie la signature seule (la chaîne de certificats est vérifiée par le hub du CT 100). */
    fun verifierSignature(
        payload: Map<String, Any?>,
        bloc: Map<String, Any?>,
        publicKey: PublicKey,
        certSha256: String,
    ): Boolean {
        val sig = Signature.getInstance("SHA256withECDSA")
        sig.initVerify(publicKey)
        sig.update(chaineSignee(payload, bloc["expires_at"] as String, certSha256).toByteArray(Charsets.UTF_8))
        return sig.verify(Base64.getDecoder().decode(bloc["signature"] as String))
    }
}
