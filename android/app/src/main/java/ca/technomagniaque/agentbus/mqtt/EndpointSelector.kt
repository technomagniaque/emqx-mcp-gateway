package ca.technomagniaque.agentbus.mqtt

import org.bouncycastle.util.IPAddress

/** Point d'accès mTLS vers une passerelle de zone. */
data class Endpoint(val host: String, val port: Int, val mutualTls: Boolean, val label: String)

/** Validation et sélection de points d'accès mTLS (aucune adresse par défaut intégrée à l'application). */
object EndpointSelector {

    const val DEFAULT_PORT = 8883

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
    fun uniqueEndpoint(host: String, port: Int = DEFAULT_PORT): Endpoint {
        val normalized = normalizeHost(host)
        require(port in 1..65535) { "port hors bornes (1..65535) : $port" }
        val displayHost = if (normalized.contains(':')) "[$normalized]" else normalized
        return Endpoint(normalized, port, mutualTls = true, label = "$displayHost:$port (mTLS)")
    }

    /** Points d'accès mTLS à essayer, ou liste vide si aucun réseau ou aucune zone configurée. */
    fun candidates(
        transport: Transport,
        endpoints: List<Endpoint>,
    ): List<Endpoint> {
        if (transport == Transport.NONE || endpoints.isEmpty()) return emptyList()
        endpoints.forEach { require(it.mutualTls) { "une passerelle exige mTLS obligatoire : ${it.label}" } }
        return endpoints
    }
}
