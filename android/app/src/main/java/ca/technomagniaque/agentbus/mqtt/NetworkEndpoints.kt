package ca.technomagniaque.agentbus.mqtt

import android.content.Context
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.util.Log
import ca.technomagniaque.agentbus.R
import ca.technomagniaque.agentbus.crypto.CertificateImporter
import ca.technomagniaque.agentbus.crypto.KeyAliases
import ca.technomagniaque.agentbus.crypto.KeystoreManager
import ca.technomagniaque.agentbus.crypto.SecretStore
import java.net.Inet4Address
import java.net.InetAddress
import java.security.Security

/**
 * Lien entre Android et la logique pure de [EndpointSelector] / [DualStackResolver] / [BusClient] :
 * réseau par défaut, configuration du point d'accès unique, résolveur DNS du réseau actif,
 * état de la clé TLS, du certificat et du mot de passe.
 */
class NetworkEndpoints(private val context: Context) {

    companion object {
        /** Fournisseur JCA de l'Android Keystore qui signe avec les clés opaques (`NONEwithECDSA`). */
        const val KEYSTORE_SIGNER_PROVIDER = "AndroidKeyStoreBCWorkaround"
        private const val PREFS = "agentbus"
        private const val KEY_BROKER_HOST = "broker_host"
        private const val KEY_BROKER_PORT = "broker_port"
    }

    private val cm = context.getSystemService(ConnectivityManager::class.java)
    private val prefs = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)

    /** Point d'accès unique configuré (défaut `hfd092be1bq.sn.mynetname.net:8883`, toujours mTLS). */
    fun configuredEndpoint(): Endpoint {
        val host = prefs.getString(KEY_BROKER_HOST, EndpointSelector.DEFAULT_HOST) ?: EndpointSelector.DEFAULT_HOST
        val port = prefs.getInt(KEY_BROKER_PORT, EndpointSelector.DEFAULT_PORT)
        return try {
            EndpointSelector.uniqueEndpoint(host, port)
        } catch (e: IllegalArgumentException) {
            Log.w(BusService.LOG_TAG, "configuration broker invalide ($host:$port), repli défaut : ${e.message}")
            EndpointSelector.INTERNET
        }
    }

    /** Valide et enregistre le point d'accès unique (hôte DNS, IPv4 ou IPv6 + port). */
    fun saveEndpoint(host: String, port: Int): Endpoint {
        val endpoint = EndpointSelector.uniqueEndpoint(host, port)
        check(
            prefs.edit()
                .putString(KEY_BROKER_HOST, endpoint.host)
                .putInt(KEY_BROKER_PORT, endpoint.port)
                .commit()
        ) { "écriture de la configuration broker impossible" }
        return endpoint
    }

    /** Résolveur DNS lié au réseau actif (retourne `A` et `AAAA` du réseau courant). */
    fun resolver(): HostResolver = HostResolver { host ->
        val network = cm.activeNetwork
        (network?.getAllByName(host) ?: InetAddress.getAllByName(host)).toList()
    }

    /** Points d'accès à essayer, d'après le réseau par défaut actuel (E1 : adresse unique mTLS). */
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
        val devLegacyLan = EndpointSelector.DEV_LEGACY_LAN_ENABLED
        val ipv4 = if (devLegacyLan) {
            cm.getLinkProperties(network)?.linkAddresses
                ?.mapNotNull { (it.address as? Inet4Address)?.hostAddress }
                ?: emptyList()
        } else {
            emptyList()
        }
        return EndpointSelector.candidates(transport, ipv4, configuredEndpoint(), devLegacyLan)
    }

    /**
     * Accès mTLS prêt (clé TLS + certificat homelab-ca). Le mot de passe EMQX est **facultatif** (E4) :
     * s'il est présent dans [SecretStore] (transition), il est envoyé ; sinon connexion par certificat seul.
     */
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
        val bytes = password?.let { chars ->
            try {
                String(chars).toByteArray(Charsets.UTF_8)
            } finally {
                chars.fill('\u0000')
            }
        }?.takeIf { it.isNotEmpty() }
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
