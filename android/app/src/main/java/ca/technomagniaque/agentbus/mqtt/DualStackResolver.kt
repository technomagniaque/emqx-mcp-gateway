package ca.technomagniaque.agentbus.mqtt

import org.bouncycastle.util.IPAddress
import java.net.Inet4Address
import java.net.Inet6Address
import java.net.InetAddress
import java.net.InetSocketAddress

/** Résolution DNS injectable (système sur le téléphone, faux résolveur dans les tests JVM). */
fun interface HostResolver {
    fun resolve(host: String): List<InetAddress>
}

/**
 * Résolution et sélection d'adresse double pile IPv6 / IPv4 (E2, RFC 8305 §5).
 *
 * - Résout le nom (`A` et `AAAA`) via un [HostResolver] injectable.
 * - Ordonne **IPv6 en premier** puis alterne IPv6/IPv4 (sans doublon, aucune IPv4 codée en dur).
 * - Les littéraux IPv4/IPv6 (avec ou sans crochets) ne déclenchent aucun appel DNS.
 * - [targetSocketAddress] lie le nom d'hôte d'origine aux octets IP choisis : Netty ouvre la socket
 *   exactement sur cette famille sans seconde résolution DNS, tout en gardant le SNI et la vérification
 *   HTTPS du certificat sur le nom DNS.
 */
object DualStackResolver {

    sealed class AttemptResult<out T> {
        data class Connected<T>(val value: T, val address: InetAddress) : AttemptResult<T>()
        data class Failed(val errors: List<String>) : AttemptResult<Nothing>() {
            fun summary(): String = errors.joinToString(" ; ")
        }
    }

    /** Résolveur système par défaut (`InetAddress.getAllByName`, retourne `A` et `AAAA`). */
    fun systemResolver(): HostResolver = HostResolver { host -> InetAddress.getAllByName(host).toList() }

    /** Étiquette courte de famille d'adresse. */
    fun familyLabel(address: InetAddress): String = if (address is Inet6Address) "IPv6" else "IPv4"

    /** Format lisible pour les journaux (crochets autour d'une IPv6). */
    fun formatAddress(address: InetAddress): String {
        val raw = address.hostAddress ?: "?"
        return if (address is Inet6Address) "[$raw]" else raw
    }

    /** Parse un littéral IPv4 ou IPv6 (avec ou sans crochets `[…]` pour IPv6), ou `null` pour un nom DNS. */
    fun parseIpLiteral(host: String): InetAddress? {
        val trimmed = host.trim()
        val hasBrackets = trimmed.startsWith('[') && trimmed.endsWith(']')
        val candidate = if (hasBrackets) trimmed.substring(1, trimmed.length - 1) else trimmed
        if (candidate.isEmpty()) return null
        val ipv6Base = candidate.substringBefore('%')
        val isV6 = IPAddress.isValidIPv6(ipv6Base) && (
            !candidate.contains('%') || candidate.substringAfter('%').matches(Regex("[A-Za-z0-9._-]+"))
        )
        if (isV6) return InetAddress.getByName(candidate)
        if (hasBrackets) throw IllegalArgumentException("crochets réservés à une adresse IPv6 : '$host'")
        if (IPAddress.isValidIPv4(candidate)) return InetAddress.getByName(candidate)
        return null
    }

    /** Déduplique et entrelace IPv6/IPv4 en commençant par IPv6 (RFC 8305 §5). */
    fun interleave(addresses: List<InetAddress>): List<InetAddress> {
        val unique = addresses.distinct()
        val v6 = unique.filterIsInstance<Inet6Address>()
        val v4 = unique.filterIsInstance<Inet4Address>()
        val ordered = ArrayList<InetAddress>(v6.size + v4.size)
        val max = maxOf(v6.size, v4.size)
        for (i in 0 until max) {
            if (i < v6.size) ordered += v6[i]
            if (i < v4.size) ordered += v4[i]
        }
        return ordered
    }

    /** Résout [host] et ordonne les adresses IPv6/IPv4 (sans DNS pour un littéral IP). */
    fun resolveOrdered(host: String, resolver: HostResolver = systemResolver()): List<InetAddress> {
        parseIpLiteral(host)?.let { return listOf(it) }
        return interleave(resolver.resolve(host))
    }

    /**
     * Essaie les adresses résolues dans l'ordre double pile jusqu'au premier succès.
     * [attempt] renvoie `(valeur, null)` en cas de succès ou `(null, raison)` en cas d'échec.
     */
    fun <T> connectFirst(
        host: String,
        resolver: HostResolver,
        attempt: (InetAddress) -> Pair<T?, String?>,
    ): AttemptResult<T> {
        val addresses = try {
            resolveOrdered(host, resolver)
        } catch (e: Exception) {
            return AttemptResult.Failed(listOf("DNS $host : ${e.javaClass.simpleName}: ${e.message}"))
        }
        if (addresses.isEmpty()) {
            return AttemptResult.Failed(listOf("DNS $host : aucune adresse IPv4 ou IPv6"))
        }
        val errors = mutableListOf<String>()
        for (addr in addresses) {
            val (value, err) = attempt(addr)
            if (err == null && value != null) return AttemptResult.Connected(value, addr)
            errors += "${formatAddress(addr)} (${familyLabel(addr)}) : ${err ?: "échec inconnu"}"
        }
        return AttemptResult.Failed(errors)
    }

    /**
     * Associe les octets de [address] au nom [Endpoint.host] : `socketAddress.address` cible la famille
     * choisie sans seconde résolution DNS, `socketAddress.hostString` conserve le nom DNS pour SNI/HTTPS.
     */
    fun targetSocketAddress(endpoint: Endpoint, address: InetAddress): InetSocketAddress {
        val bound = if (address is Inet6Address && address.scopeId != 0) {
            Inet6Address.getByAddress(endpoint.host, address.address, address.scopeId)
        } else {
            InetAddress.getByAddress(endpoint.host, address.address)
        }
        return InetSocketAddress(bound, endpoint.port)
    }
}
