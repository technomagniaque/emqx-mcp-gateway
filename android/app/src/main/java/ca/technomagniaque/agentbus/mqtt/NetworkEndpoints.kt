package ca.technomagniaque.agentbus.mqtt

import android.content.Context
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import ca.technomagniaque.agentbus.crypto.KeystoreManager
import ca.technomagniaque.agentbus.federation.MaZone
import ca.technomagniaque.agentbus.federation.MaZoneStore
import java.net.InetAddress
import java.security.Security

/**
 * Lien entre Android et la sélection réseau/mTLS de [MaZone] :
 * aucune adresse ni AC par défaut n'est codée en dur dans l'application.
 */
class NetworkEndpoints(private val context: Context) {

    companion object {
        /** Fournisseur JCA de l'Android Keystore qui signe avec les clés opaques (`NONEwithECDSA`). */
        const val KEYSTORE_SIGNER_PROVIDER = "AndroidKeyStoreBCWorkaround"
    }

    private val cm = context.getSystemService(ConnectivityManager::class.java)

    fun zoneActuelle(): MaZone? = MaZoneStore(context).charger()

    /** Résolveur DNS lié au réseau actif (retourne `A` et `AAAA` du réseau courant). */
    fun resolver(): HostResolver = HostResolver { host ->
        val network = cm.activeNetwork
        (network?.getAllByName(host) ?: InetAddress.getAllByName(host)).toList()
    }

    /** Points d'accès mTLS ordonnés pour la zone inscrite, ou vide sans réseau / sans zone. */
    fun candidates(): List<Endpoint> {
        val zone = runCatching { zoneActuelle() }.getOrNull() ?: return emptyList()
        val network = cm.activeNetwork ?: return emptyList()
        val caps = cm.getNetworkCapabilities(network) ?: return emptyList()
        val transport = when {
            caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN) -> EndpointSelector.Transport.VPN
            caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) -> EndpointSelector.Transport.WIFI
            caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) -> EndpointSelector.Transport.ETHERNET
            caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) -> EndpointSelector.Transport.CELLULAR
            else -> EndpointSelector.Transport.NONE
        }
        return EndpointSelector.candidates(transport, zone.accesOrdonnes().map { it.endpoint })
    }

    /** Accès mTLS prêt pour [zone] (clé TLS matérielle et chaîne signée par l'AC de la zone). */
    fun internet(zone: MaZone): InternetAvailability {
        val km = KeystoreManager()
        val alias = zone.aliasCleTls
        if (!km.exists(alias)) {
            return InternetAvailability.Unavailable("clé $alias absente (inscription requise)")
        }
        val ca = zone.caCertificate()
        val chain = km.certificateChain(alias)
        val leaf = chain.firstOrNull()
            ?: return InternetAvailability.Unavailable("certificat $alias absent")
        if (leaf.issuerX500Principal != ca.subjectX500Principal) {
            return InternetAvailability.Unavailable("certificat $alias non émis par l'AC de la zone")
        }
        val signer = Security.getProvider(KEYSTORE_SIGNER_PROVIDER)
            ?: return InternetAvailability.Unavailable("fournisseur $KEYSTORE_SIGNER_PROVIDER introuvable")
        return InternetAvailability.Ready(InternetAccess(km.tlsIdentity(alias), signer))
    }

    fun watch(onChange: () -> Unit): () -> Unit {
        val cb = object : ConnectivityManager.NetworkCallback() {
            override fun onAvailable(network: Network) = onChange()
            override fun onLost(network: Network) = onChange()
        }
        cm.registerDefaultNetworkCallback(cb)
        return { cm.unregisterNetworkCallback(cb) }
    }
}
