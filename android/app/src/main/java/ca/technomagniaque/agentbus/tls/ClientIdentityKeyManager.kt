package ca.technomagniaque.agentbus.tls

import java.net.Socket
import java.security.Principal
import java.security.PrivateKey
import java.security.cert.X509Certificate
import javax.net.ssl.SSLEngine
import javax.net.ssl.X509ExtendedKeyManager

/** Identité client TLS unique adossée à l'Android Keystore (aucune copie de la clé privée). */
class ClientIdentity(
    val alias: String,
    val privateKey: () -> PrivateKey,
    val chain: () -> Array<X509Certificate>,
)

/**
 * `KeyManager` qui ne présente **que** [identity], et seulement si le serveur demande un certificat
 * EC émis par l'une des AC d'appareils de la zone ([expectedIssuers]). Aucun rôle serveur.
 */
class ClientIdentityKeyManager(
    private val identity: ClientIdentity,
    private val expectedIssuers: List<Principal>,
) : X509ExtendedKeyManager() {

    constructor(identity: ClientIdentity, expectedIssuer: Principal) :
        this(identity, listOf(expectedIssuer))

    private fun choose(keyTypes: Array<out String>?, issuers: Array<out Principal>?): String? {
        val ecRequested = keyTypes.isNullOrEmpty() || keyTypes.any { it.uppercase().startsWith("EC") }
        val issuerOk = issuers.isNullOrEmpty() || issuers.any { req ->
            expectedIssuers.any { exp -> req.name == exp.name || req == exp }
        }
        return if (ecRequested && issuerOk) identity.alias else null
    }

    override fun chooseClientAlias(keyType: Array<out String>?, issuers: Array<out Principal>?, socket: Socket?) =
        choose(keyType, issuers)

    override fun chooseEngineClientAlias(keyType: Array<out String>?, issuers: Array<out Principal>?, engine: SSLEngine?) =
        choose(keyType, issuers)

    override fun getClientAliases(keyType: String?, issuers: Array<out Principal>?): Array<String>? =
        choose(keyType?.let { arrayOf(it) }, issuers)?.let { arrayOf(it) }

    override fun getCertificateChain(alias: String?): Array<X509Certificate>? =
        if (alias == identity.alias) identity.chain() else null

    override fun getPrivateKey(alias: String?): PrivateKey? =
        if (alias == identity.alias) identity.privateKey() else null

    override fun getServerAliases(keyType: String?, issuers: Array<out Principal>?): Array<String>? = null
    override fun chooseServerAlias(keyType: String?, issuers: Array<out Principal>?, socket: Socket?): String? = null
    override fun chooseEngineServerAlias(keyType: String?, issuers: Array<out Principal>?, engine: SSLEngine?): String? = null
}
