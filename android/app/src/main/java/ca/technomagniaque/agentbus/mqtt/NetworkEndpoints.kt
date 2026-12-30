package ca.technomagniaque.agentbus.mqtt

import android.content.Context
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import ca.technomagniaque.agentbus.crypto.KeystoreManager
import ca.technomagniaque.agentbus.federation.ConfianceLocale
import ca.technomagniaque.agentbus.federation.MaZone
import ca.technomagniaque.agentbus.federation.MaZoneStore
import ca.technomagniaque.agentbus.federation.MagasinRevocations
import java.io.File
import java.net.InetAddress
import java.security.Security
import java.security.cert.X509Certificate

/**
 * Lien entre Android et la sélection réseau/mTLS de [MaZone] :
 * aucune adresse ni AC par défaut n'est codée en dur dans l'application.
 */
class NetworkEndpoints(private val context: Context) {

    companion object {
        /** Fournisseur JCA de l'Android Keystore qui signe avec les clés opaques (`NONEwithECDSA`). */
        const val KEYSTORE_SIGNER_PROVIDER = "AndroidKeyStoreBCWorkaround"

        /** Vérifie que [leaf] est émis et signé par l'une des AC d'appareils actives de [zone] (A62, A87). */
        fun certificatEmisParAutoriteZone(
            leaf: X509Certificate,
            zone: MaZone,
            confiance: ConfianceLocale? = null,
        ): Boolean =
            zone.autoritesAppareils(confiance).any { ac ->
                leaf.issuerX500Principal == ac.subjectX500Principal &&
                    runCatching { leaf.verify(ac.publicKey) }.isSuccess
            }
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
        val chain = km.certificateChain(alias)
        val leaf = chain.firstOrNull()
            ?: return InternetAvailability.Unavailable("certificat $alias absent")
        val confianceActive = runCatching {
            MagasinRevocations(File(context.filesDir, "agentbus-revocations.json"))
                .appliquerSur(zone.confianceLocale())
        }.getOrNull() ?: return InternetAvailability.Unavailable("confiance locale illisible")
        if (!certificatEmisParAutoriteZone(leaf, zone, confianceActive)) {
            return InternetAvailability.Unavailable("certificat $alias non émis par une AC d'appareils autorisée")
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
