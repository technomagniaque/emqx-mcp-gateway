package ca.technomagniaque.agentbus.mqtt

/** Un point d'accès au broker EMQX. */
data class Endpoint(val host: String, val port: Int, val mutualTls: Boolean, val label: String)

/**
 * Choix du point d'accès (phase 2, bascule automatique) :
 * - sur un **Wi-Fi** dont l'adresse IPv4 est dans le LAN de la maison (`192.168.0.0/24`) :
 *   d'abord `192.168.0.20:8885` (TLS serveur, sans compte), puis Internet en repli ;
 * - ailleurs (données mobiles, autre Wi-Fi) : `hfd092be1bq.sn.mynetname.net:8883` (mTLS + compte).
 *
 * Le sous-réseau seul ne prouve pas qu'on est à la maison (`192.168.0.x` est courant) : c'est le
 * certificat d'EMQX, vérifié par `homelab-ca` avec l'IP `192.168.0.20`, qui le prouve. Un faux
 * réseau échoue à la poignée de main TLS et on bascule sur Internet. Pas de lecture du SSID
 * (exigerait la permission de localisation).
 */
object EndpointSelector {

    val LAN = Endpoint("192.168.0.20", 8885, mutualTls = false, label = "LAN 8885")
    val INTERNET = Endpoint("hfd092be1bq.sn.mynetname.net", 8883, mutualTls = true, label = "Internet 8883 (mTLS)")

    private const val HOME_PREFIX = "192.168.0."

    enum class Transport { WIFI, CELLULAR, ETHERNET, VPN, NONE }

    fun isHomeAddress(ipv4: String): Boolean {
        if (!ipv4.startsWith(HOME_PREFIX)) return false
        val last = ipv4.removePrefix(HOME_PREFIX).toIntOrNull() ?: return false
        return last in 1..254
    }

    /** Points d'accès à essayer, dans l'ordre. Vide s'il n'y a aucun réseau. */
    fun candidates(transport: Transport, ipv4Addresses: List<String>): List<Endpoint> = when {
        transport == Transport.NONE -> emptyList()
        (transport == Transport.WIFI || transport == Transport.ETHERNET) &&
            ipv4Addresses.any(::isHomeAddress) -> listOf(LAN, INTERNET)
        else -> listOf(INTERNET)
    }
}
