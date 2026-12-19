package ca.technomagniaque.agentbus.mqtt

import org.bouncycastle.util.IPAddress

/** Un point d'accès au broker EMQX. */
data class Endpoint(val host: String, val port: Int, val mutualTls: Boolean, val label: String)

/**
 * Choix du point d'accès (E1 — adresse unique, toujours mTLS post-quantique) :
 * - sur **tous** les réseaux (Wi-Fi maison, autre Wi-Fi, Ethernet, VPN, données mobiles) :
 *   un seul point d'accès configurable (défaut `hfd092be1bq.sn.mynetname.net:8883`), toujours mTLS
 *   TLS 1.3 `X25519MLKEM768` ;
 * - l'ancien chemin LAN `192.168.0.20:8885` anonyme est **désactivé** derrière le drapeau de
 *   développement [DEV_LEGACY_LAN_ENABLED] (`false`, code conservé sans suppression).
 */
object EndpointSelector {

    const val DEFAULT_HOST = "hfd092be1bq.sn.mynetname.net"
    const val DEFAULT_PORT = 8883

    /** Drapeau de développement : doit rester `false` hors essai local explicite. */
    const val DEV_LEGACY_LAN_ENABLED = false

    /** Ancien point d'accès LAN anonyme (désactivé par défaut depuis E1, conservé pour l'historique). */
    val LAN = Endpoint("192.168.0.20", 8885, mutualTls = false, label = "LAN 8885")
    val INTERNET = Endpoint(DEFAULT_HOST, DEFAULT_PORT, mutualTls = true, label = "Internet 8883 (mTLS)")

    private const val HOME_PREFIX = "192.168.0."
    private val DNS_LABEL_RE = Regex("^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$")
    private val ZONE_RE = Regex("^[A-Za-z0-9._-]+$")

    enum class Transport { WIFI, CELLULAR, ETHERNET, VPN, NONE }

    /** Valide et normalise un nom DNS, une IPv4 ou une IPv6 (sans crochets en sortie). */
    fun normalizeHost(raw: String): String {
        val trimmed = raw.trim()
        require(trimmed.isNotEmpty()) { "hôte vide" }
        val hasBrackets = trimmed.startsWith('[') && trimmed.endsWith(']')
        val candidate = if (hasBrackets) trimmed.substring(1, trimmed.length - 1) else trimmed
        require(candidate.isNotEmpty()) { "hôte vide" }
        require(candidate.none { it.isWhitespace() || it.code < 0x20 }) { "hôte invalide : '$raw'" }

        val ipv6Base = candidate.substringBefore('%')
        val isV6 = IPAddress.isValidIPv6(ipv6Base) &&
            (!candidate.contains('%') || ZONE_RE.matches(candidate.substringAfter('%')))
        if (isV6) return candidate
        require(!hasBrackets) { "crochets réservés à une adresse IPv6 : '$raw'" }
        if (IPAddress.isValidIPv4(candidate)) return candidate

        require(!candidate.contains(':') && !candidate.contains('/') && !candidate.contains('@') &&
            !candidate.contains('?') && !candidate.contains('#') && !candidate.contains('%')
        ) { "hôte DNS invalide : '$raw'" }
        val withoutTrailingDot = candidate.removeSuffix(".")
        require(withoutTrailingDot.length in 1..253) { "longueur de nom DNS invalide : '$raw'" }
        val labels = withoutTrailingDot.split('.')
        require(labels.all { DNS_LABEL_RE.matches(it) }) { "nom DNS invalide : '$raw'" }
        return withoutTrailingDot
    }

    /** Parse un port TCP valide (`1..65535`). */
    fun parsePort(raw: String): Int {
        val port = raw.trim().toIntOrNull() ?: throw IllegalArgumentException("port invalide : '$raw'")
        require(port in 1..65535) { "port hors bornes (1..65535) : $port" }
        return port
    }

    /** Construit un point d'accès unique validé, toujours en mTLS. */
    fun uniqueEndpoint(host: String = DEFAULT_HOST, port: Int = DEFAULT_PORT): Endpoint {
        val normalized = normalizeHost(host)
        require(port in 1..65535) { "port hors bornes (1..65535) : $port" }
        val displayHost = if (normalized.contains(':')) "[$normalized]" else normalized
        return Endpoint(normalized, port, mutualTls = true, label = "$displayHost:$port (mTLS)")
    }

    fun isHomeAddress(ipv4: String): Boolean {
        if (!ipv4.startsWith(HOME_PREFIX)) return false
        val last = ipv4.removePrefix(HOME_PREFIX).toIntOrNull() ?: return false
        return last in 1..254
    }

    /** Points d'accès à essayer, dans l'ordre. Vide s'il n'y a aucun réseau. */
    fun candidates(
        transport: Transport,
        ipv4Addresses: List<String>,
        endpoint: Endpoint = INTERNET,
        devLegacyLanEnabled: Boolean = DEV_LEGACY_LAN_ENABLED,
    ): List<Endpoint> {
        require(endpoint.mutualTls) { "le point d'accès unique doit exiger le mTLS (E1)" }
        return when {
            transport == Transport.NONE -> emptyList()
            devLegacyLanEnabled &&
                (transport == Transport.WIFI || transport == Transport.ETHERNET) &&
                ipv4Addresses.any(::isHomeAddress) -> listOf(LAN, endpoint)
            else -> listOf(endpoint)
        }
    }
}
