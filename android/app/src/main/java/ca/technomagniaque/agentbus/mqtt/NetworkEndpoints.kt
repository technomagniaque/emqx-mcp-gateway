package ca.technomagniaque.agentbus.mqtt

import android.content.Context
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import ca.technomagniaque.agentbus.R
import ca.technomagniaque.agentbus.crypto.CertificateImporter
import ca.technomagniaque.agentbus.crypto.KeyAliases
import ca.technomagniaque.agentbus.crypto.KeystoreManager
import ca.technomagniaque.agentbus.crypto.SecretStore
import java.net.Inet4Address
import java.security.Security

/**
 * Lien entre Android et la logique pure de [EndpointSelector] / [BusClient] : réseau par défaut,
 * état de la clé TLS, du certificat et du mot de passe.
 */
class NetworkEndpoints(private val context: Context) {

    companion object {
        /** Fournisseur JCA de l'Android Keystore qui signe avec les clés opaques (`NONEwithECDSA`). */
        const val KEYSTORE_SIGNER_PROVIDER = "AndroidKeyStoreBCWorkaround"
    }

    private val cm = context.getSystemService(ConnectivityManager::class.java)

    /** Points d'accès à essayer, d'après le réseau par défaut actuel. */
    fun candidates(): List<Endpoint> {
        val network = cm.activeNetwork ?: return emptyList()
        val caps = cm.getNetworkCapabilities(network) ?: return emptyList()
        val transport = when {
            caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN) -> EndpointSelector.Transport.VPN
            caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) -> EndpointSelector.Transport.WIFI
            caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) -> EndpointSelector.Transport.ETHERNET
            caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) -> EndpointSelector.Transport.CELLULAR
            else -> EndpointSelector.Transport.NONE
        }
        val ipv4 = cm.getLinkProperties(network)?.linkAddresses
            ?.mapNotNull { (it.address as? Inet4Address)?.hostAddress }
            ?: emptyList()
        return EndpointSelector.candidates(transport, ipv4)
    }

    /** Accès 8883 prêt (clé TLS + certificat homelab-ca + mot de passe), ou la raison du manque. */
    fun internet(): InternetAvailability {
        val km = KeystoreManager()
        if (!km.exists(KeyAliases.TLS)) {
            return InternetAvailability.Unavailable("clé ${KeyAliases.TLS} absente (bouton « Créer la clé TLS et sa CSR »)")
        }
        val importer = CertificateImporter(context.resources.openRawResource(R.raw.homelab_ca))
        if (!importer.isImported(KeyAliases.TLS)) {
            return InternetAvailability.Unavailable("certificat ${KeyAliases.TLS} non importé")
        }
        val password = SecretStore(context).emqxPassword()
            ?: return InternetAvailability.Unavailable("mot de passe EMQX absent")
        val bytes = String(password).toByteArray(Charsets.UTF_8)
        password.fill('\u0000')
        val signer = Security.getProvider(KEYSTORE_SIGNER_PROVIDER)
            ?: return InternetAvailability.Unavailable("fournisseur $KEYSTORE_SIGNER_PROVIDER introuvable")
        return InternetAvailability.Ready(InternetAccess(km.tlsIdentity(), bytes, signer))
    }

    /** Prévient [onChange] à chaque changement de réseau par défaut. Renvoie de quoi se désinscrire. */
    fun watch(onChange: () -> Unit): () -> Unit {
        val cb = object : ConnectivityManager.NetworkCallback() {
            override fun onAvailable(network: Network) = onChange()
            override fun onLost(network: Network) = onChange()
        }
        cm.registerDefaultNetworkCallback(cb)
        return { cm.unregisterNetworkCallback(cb) }
    }
}
