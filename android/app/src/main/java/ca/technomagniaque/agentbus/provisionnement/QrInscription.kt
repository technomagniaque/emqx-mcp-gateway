package ca.technomagniaque.agentbus.provisionnement

import ca.technomagniaque.agentbus.bus.CanonicalJson
import ca.technomagniaque.agentbus.federation.IdentifiantsFederation
import ca.technomagniaque.agentbus.mqtt.EndpointSelector
import java.math.BigInteger
import java.net.URI
import java.security.MessageDigest
import java.security.cert.X509Certificate
import java.time.Instant
import java.time.format.DateTimeParseException

/**
 * Données d'inscription lues depuis un QR code (E3) — format JSON versionné **v1** :
 *
 * ```json
 * {
 *   "v": 1,
 *   "service": "https://inscription.example:8443",
 *   "ca_sha256": "<64 hex minuscules : empreinte SHA-256 DER de l'AC épinglée>",
 *   "code": "<code à usage unique, 16..128 caractères [A-Za-z0-9._~-]>",
 *   "expire": "2026-12-20T01:00:00Z"
 * }
 * ```
 *
 * Le protocole réseau derrière `service` n'est **pas** fixé à ce stade (étape C avec Étienne).
 * [toString] masque systématiquement [code] pour éviter toute fuite dans les journaux.
 */
data class QrInscription(
    val version: Int,
    val serviceUrl: String,
    val caSha256: String,
    val code: String,
    val expire: Instant,
    val zoneId: String? = null,
    val organisationId: String? = null,
) {
    init {
        require(version == VERSION_ACTUELLE) { "version de QR non supportée : $version (attendu $VERSION_ACTUELLE)" }
        validerServiceUrl(serviceUrl)
        require(HEX64_RE.matches(caSha256)) { "empreinte SHA-256 de l'AC invalide" }
        require(CODE_RE.matches(code)) { "code d'inscription invalide (16..128 caractères [A-Za-z0-9._~-])" }
        zoneId?.let { IdentifiantsFederation.validerSlug(it, "zone") }
        organisationId?.let { IdentifiantsFederation.validerSlug(it, "organisation") }
    }

    /** Vrai dès que [now] atteint ou dépasse [expire]. */
    fun isExpired(now: Instant): Boolean = !now.isBefore(expire)

    /** Vérifie en temps constant que [ca] correspond exactement à l'empreinte épinglée [caSha256]. */
    fun correspondAc(ca: X509Certificate): Boolean =
        empreinteCorrespond(ca, caSha256)

    /** Représentation JSON compacte canonique (v1, champs `zone` / `organisation` optionnels). */
    fun toJson(): String = CanonicalJson.compact(
        linkedMapOf<String, Any?>(
            "v" to version,
            "service" to serviceUrl,
            "ca_sha256" to caSha256.lowercase(),
            "code" to code,
            "expire" to expire.toString(),
        ).apply {
            zoneId?.let { put("zone", it) }
            organisationId?.let { put("organisation", it) }
        }
    )

    override fun toString(): String {
        val zonePart = zoneId?.let { ", zone=$it" } ?: ""
        val orgPart = organisationId?.let { ", organisation=$it" } ?: ""
        return "QrInscription(version=$version, serviceUrl=$serviceUrl, caSha256=${caSha256.take(12)}…, code=***REMOVED***, expire=$expire$zonePart$orgPart)"
    }

    companion object {
        const val VERSION_ACTUELLE = 1
        const val MAX_JSON_BYTES = 4096
        private val HEX64_RE = Regex("^[0-9a-f]{64}$")
        private val CODE_RE = Regex("^[A-Za-z0-9._~-]{16,128}$")
        private val CLES_REQUISES = setOf("v", "service", "ca_sha256", "code", "expire")

        /** Calcule l'empreinte SHA-256 hexadécimale minuscule du certificat DER. */
        fun sha256Certificat(cert: X509Certificate): String =
            MessageDigest.getInstance("SHA-256").digest(cert.encoded)
                .joinToString("") { "%02x".format(it) }

        /** Comparaison en temps constant entre l'empreinte DER de [cert] et [attendueHex]. */
        fun empreinteCorrespond(cert: X509Certificate, attendueHex: String): Boolean {
            if (!HEX64_RE.matches(attendueHex.lowercase())) return false
            val reelle = MessageDigest.getInstance("SHA-256").digest(cert.encoded)
            val attendue = ByteArray(32) { i ->
                attendueHex.substring(2 * i, 2 * i + 2).toInt(16).toByte()
            }
            return MessageDigest.isEqual(reelle, attendue)
        }

        /** Analyse et valide strictement un QR JSON v1. */
        fun parse(rawJson: String): QrInscription {
            require(rawJson.toByteArray(Charsets.UTF_8).size <= MAX_JSON_BYTES) {
                "QR d'inscription trop volumineux (> $MAX_JSON_BYTES octets)"
            }
            val parsed = try {
                CanonicalJson.parse(rawJson)
            } catch (e: IllegalArgumentException) {
                throw IllegalArgumentException("JSON de QR invalide : ${e.message}", e)
            }
            val obj = parsed as? Map<*, *> ?: throw IllegalArgumentException("le QR d'inscription doit être un objet JSON")
            val manquantes = CLES_REQUISES.filterNot { obj.containsKey(it) }
            require(manquantes.isEmpty()) { "champs QR manquants : ${manquantes.joinToString(", ")}" }

            val versionVal = obj["v"] as? BigInteger
                ?: throw IllegalArgumentException("champ 'v' entier attendu")
            val version = try {
                versionVal.intValueExact()
            } catch (_: ArithmeticException) {
                throw IllegalArgumentException("version de QR hors bornes : $versionVal")
            }
            val service = (obj["service"] as? String)?.trim()
                ?: throw IllegalArgumentException("champ 'service' textuel attendu")
            val caHex = (obj["ca_sha256"] as? String)?.trim()?.lowercase()
                ?: throw IllegalArgumentException("champ 'ca_sha256' textuel attendu")
            val code = (obj["code"] as? String)?.trim()
                ?: throw IllegalArgumentException("champ 'code' textuel attendu")
            val expireRaw = (obj["expire"] as? String)?.trim()
                ?: throw IllegalArgumentException("champ 'expire' textuel attendu")
            val expire = try {
                Instant.parse(expireRaw)
            } catch (e: DateTimeParseException) {
                throw IllegalArgumentException("date 'expire' ISO-8601 UTC invalide : '$expireRaw'", e)
            }
            val zoneId = (obj["zone"] as? String)?.trim()?.takeIf { it.isNotEmpty() }
            val organisationId = (obj["organisation"] as? String)?.trim()?.takeIf { it.isNotEmpty() }
            return QrInscription(version, service, caHex, code, expire, zoneId, organisationId)
        }

        /** Valide strictement l'URL HTTPS du service (DNS, IPv4 ou IPv6 `[...]`, pas d'identifiants ni de traversée). */
        fun validerServiceUrl(rawUrl: String) {
            require(rawUrl.isNotEmpty() && rawUrl.none { it.isWhitespace() || it.code < 0x20 }) {
                "URL de service invalide : '$rawUrl'"
            }
            val uri = try {
                URI(rawUrl)
            } catch (e: Exception) {
                throw IllegalArgumentException("URL de service malformée : '$rawUrl'", e)
            }
            require(uri.scheme?.lowercase() == "https") { "le service d'inscription doit utiliser HTTPS : '$rawUrl'" }
            require(uri.rawUserInfo == null) { "identifiants interdits dans l'URL du service" }
            require(uri.rawQuery == null && uri.rawFragment == null) { "paramètres/fragment interdits dans l'URL du service" }
            val host = uri.host ?: throw IllegalArgumentException("hôte absent dans l'URL du service : '$rawUrl'")
            EndpointSelector.normalizeHost(host)
            val port = uri.port
            require(port == -1 || port in 1..65535) { "port hors bornes dans l'URL du service : $port" }
            val path = uri.rawPath.orEmpty()
            require(!path.contains("..") && !path.contains('\\')) { "chemin interdit dans l'URL du service : '$path'" }
        }
    }
}
