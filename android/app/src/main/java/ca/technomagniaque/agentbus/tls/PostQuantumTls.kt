package ca.technomagniaque.agentbus.tls

import io.netty.buffer.ByteBufAllocator
import io.netty.channel.Channel
import io.netty.channel.ChannelHandlerContext
import io.netty.handler.ssl.ApplicationProtocolConfig
import io.netty.handler.ssl.ApplicationProtocolNegotiator
import io.netty.handler.ssl.ClientAuth
import io.netty.handler.ssl.IdentityCipherSuiteFilter
import io.netty.handler.ssl.JdkSslContext
import io.netty.handler.ssl.SslContext
import io.netty.handler.ssl.SslHandler
import java.util.concurrent.Executor
import javax.net.ssl.SSLSessionContext
import org.bouncycastle.jce.provider.BouncyCastleProvider
import org.bouncycastle.jsse.BCSSLConnection
import org.bouncycastle.jsse.BCSSLEngine
import org.bouncycastle.jsse.BCSSLSocket
import org.bouncycastle.jsse.provider.BouncyCastleJsseProvider
import org.bouncycastle.tls.NamedGroup
import org.bouncycastle.tls.TlsContext
import org.bouncycastle.tls.crypto.impl.jcajce.JcaTlsCryptoProvider
import java.security.KeyStore
import java.security.Provider
import java.security.SecureRandom
import java.security.cert.X509Certificate
import javax.net.ssl.HostnameVerifier
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLEngine
import javax.net.ssl.SSLSocket
import javax.net.ssl.TrustManagerFactory
import javax.net.ssl.X509ExtendedKeyManager

/** Résultat d'une poignée de main TLS réussie, pour le journal. */
data class TlsHandshakeInfo(
    val host: String,
    val port: Int,
    val protocol: String,
    val cipherSuite: String,
    val group: String,
    val peerSubject: String,
)

/**
 * TLS 1.3 **post-quantique** pour le point d'accès mTLS unique (défaut `hfd092be1bq.sn.mynetname.net:8883`,
 * sur **tous** les réseaux : règle E1 et règle post-quantique d'apart-lab, échange hybride ML-KEM obligatoire).
 *
 * - Pile : Bouncy Castle JSSE 1.87 avec des instances privées de `BouncyCastleJsseProvider` et
 *   `BouncyCastleProvider` (jamais enregistrées dans `Security` : le « BC » réduit d'Android reste intact).
 * - Échange de clés : **`X25519MLKEM768` seul** (groupes supportés et part de clé initiale). Un serveur
 *   qui ne le propose pas fait échouer la poignée de main ; après coup, le groupe réellement négocié
 *   est relu et la connexion est fermée s'il diffère (défense en profondeur, avant tout envoi MQTT).
 * - Confiance : `homelab-ca` seule (pas les AC du système) + vérification du nom d'hôte (`HTTPS`).
 * - Certificat client : [ClientIdentityKeyManager] (clé `agent-pixel11pro-tls` du Keystore).
 *   BC signe le CertificateVerify de TLS 1.3 en `NoneWithECDSA` ; son fournisseur refuse une clé
 *   opaque du Keystore (`InvalidKeyException`), il se rabat alors sur [alternateSigner] (le fournisseur
 *   de l'Android Keystore) : la clé StrongBox doit donc autoriser `DIGEST_NONE`.
 */
object PostQuantumTls {

    const val GROUP = "X25519MLKEM768"
    private const val SESSION_MARK = "ca.technomagniaque.agentbus.pq-handshake"
    const val PROTOCOL = "TLSv1.3"
    val CIPHER_SUITES = listOf("TLS_AES_256_GCM_SHA384", "TLS_AES_128_GCM_SHA256", "TLS_CHACHA20_POLY1305_SHA256")

    /** Fournisseur JSSE privé ; [alternateSigner] signe avec les clés que BC ne sait pas lire. */
    fun jsseProvider(alternateSigner: Provider?): BouncyCastleJsseProvider {
        val crypto = JcaTlsCryptoProvider().setProvider(BouncyCastleProvider())
        if (alternateSigner != null) crypto.setAlternateProvider(alternateSigner)
        return BouncyCastleJsseProvider(false, crypto)
    }

    /** [SSLContext] TLS client BC : confiance `homelab-ca` seule, identité client [keyManager]. */
    fun sslContext(
        trustAnchor: X509Certificate,
        keyManager: X509ExtendedKeyManager?,
        provider: BouncyCastleJsseProvider,
    ): SSLContext {
        val trustStore = KeyStore.getInstance(KeyStore.getDefaultType()).apply {
            load(null, null)
            setCertificateEntry("homelab-ca", trustAnchor)
        }
        val tmf = TrustManagerFactory.getInstance("PKIX", provider).apply { init(trustStore) }
        return SSLContext.getInstance("TLS", provider).apply {
            init(keyManager?.let { arrayOf(it) }, tmf.trustManagers, SecureRandom())
        }
    }

    /**
     * [SslContext] Netty à injecter dans HiveMQ ([HiveMqTls.inject]). [onHandshake] reçoit le groupe
     * négocié ; [onRejected] est appelé (et le canal fermé) si l'échange n'est pas hybride ;
     * [onChannel] reçoit le [Channel] Netty dès l'ajout du gestionnaire TLS (fermeture propre Happy Eyeballs).
     */
    fun nettyContext(
        sslContext: SSLContext,
        onHandshake: (TlsHandshakeInfo) -> Unit = {},
        onRejected: (String) -> Unit = {},
        onChannel: (Channel) -> Unit = {},
    ): SslContext {
        val jdk = JdkSslContext(
            sslContext, true, CIPHER_SUITES, IdentityCipherSuiteFilter.INSTANCE,
            ApplicationProtocolConfig.DISABLED, ClientAuth.NONE, arrayOf(PROTOCOL), false,
        )
        return PqSslContext(jdk, onHandshake, onRejected, onChannel)
    }

    /**
     * Vérificateur à donner à HiveMQ (`sslConfig().hostnameVerifier(...)`) : HiveMQ l'appelle après la
     * poignée de main et **avant** d'envoyer CONNECT (donc le mot de passe). Il n'accepte qu'une session
     * marquée par notre contexte (groupe hybride confirmé, nom d'hôte déjà vérifié par BC). Si HiveMQ
     * avait recréé son propre contexte (Conscrypt, sans ML-KEM), la session ne serait pas marquée :
     * la connexion échoue au lieu de partir en clair post-quantique. Échec fermé.
     */
    val CONFIRMED_SESSION_VERIFIER = HostnameVerifier { _, session ->
        (session?.getValue(SESSION_MARK) as? TlsHandshakeInfo)?.group == GROUP
    }

    /** Impose TLS 1.3, le seul groupe [GROUP] et la vérification du nom d'hôte sur un moteur BC. */
    fun restrict(engine: SSLEngine) {
        val bc = engine as? BCSSLEngine
            ?: throw IllegalStateException("moteur TLS ${engine.javaClass.name} : Bouncy Castle JSSE attendu")
        bc.parameters = bc.parameters.apply {
            namedGroups = arrayOf(GROUP)
            earlyKeyShares = arrayOf(GROUP)
            protocols = arrayOf(PROTOCOL)
            cipherSuites = CIPHER_SUITES.toTypedArray()
            endpointIdentificationAlgorithm = "HTTPS"
        }
    }

    /** Même chose côté serveur de test (ou tout socket BC). */
    fun restrict(socket: SSLSocket, groups: Array<String> = arrayOf(GROUP)) {
        val bc = socket as BCSSLSocket
        bc.parameters = bc.parameters.apply {
            namedGroups = groups
            protocols = arrayOf(PROTOCOL)
        }
    }

    /**
     * Groupe d'échange de clés **réellement négocié** (nom BC, ex. `X25519MLKEM768`, `x25519`), lu dans le
     * contexte TLS de Bouncy Castle. BC n'a pas d'API publique pour cela : lecture par réflexion de
     * `ProvSSLConnection.getTlsContext()` (méthode protégée de notre propre dépendance, version épinglée).
     * Renvoie `null` si la lecture est impossible.
     */
    fun negotiatedGroup(connection: BCSSLConnection?): String? {
        if (connection == null) return null
        return try {
            val m = generateSequence<Class<*>>(connection.javaClass) { it.superclass }
                .firstNotNullOfOrNull { c -> c.declaredMethods.firstOrNull { it.name == "getTlsContext" && it.parameterCount == 0 } }
                ?: return null
            m.isAccessible = true
            val ctx = m.invoke(connection) as? TlsContext ?: return null
            NamedGroup.getName(ctx.securityParametersConnection.negotiatedGroup)   // getStandardName() rend null pour les hybrides
        } catch (e: ReflectiveOperationException) {
            null
        } catch (e: SecurityException) {
            null
        }
    }

    private class TrackedSslHandler(
        engine: SSLEngine,
        startTls: Boolean,
        delegatedTaskExecutor: Executor?,
        private val onChannel: (Channel) -> Unit,
    ) : SslHandler(engine, startTls, delegatedTaskExecutor ?: Executor { it.run() }) {
        override fun handlerAdded(ctx: ChannelHandlerContext) {
            super.handlerAdded(ctx)
            onChannel(ctx.channel())
        }
    }

    private class PqSslContext(
        private val delegate: SslContext,
        private val onHandshake: (TlsHandshakeInfo) -> Unit,
        private val onRejected: (String) -> Unit,
        private val onChannel: (Channel) -> Unit,
    ) : SslContext() {

        override fun isClient(): Boolean = delegate.isClient
        override fun cipherSuites(): List<String> = delegate.cipherSuites()
        override fun applicationProtocolNegotiator(): ApplicationProtocolNegotiator = delegate.applicationProtocolNegotiator()
        override fun sessionContext(): SSLSessionContext = delegate.sessionContext()

        override fun newEngine(alloc: ByteBufAllocator): SSLEngine =
            delegate.newEngine(alloc).also(::restrict)

        override fun newEngine(alloc: ByteBufAllocator, peerHost: String, peerPort: Int): SSLEngine =
            delegate.newEngine(alloc, peerHost, peerPort).also(::restrict)

        override fun newHandler(alloc: ByteBufAllocator, startTls: Boolean): SslHandler =
            buildHandler(newEngine(alloc), startTls, null)

        override fun newHandler(alloc: ByteBufAllocator, peerHost: String, peerPort: Int, startTls: Boolean): SslHandler =
            buildHandler(newEngine(alloc, peerHost, peerPort), startTls, null)

        override fun newHandler(alloc: ByteBufAllocator, startTls: Boolean, executor: Executor): SslHandler =
            buildHandler(newEngine(alloc), startTls, executor)

        override fun newHandler(
            alloc: ByteBufAllocator,
            peerHost: String,
            peerPort: Int,
            startTls: Boolean,
            executor: Executor,
        ): SslHandler = buildHandler(newEngine(alloc, peerHost, peerPort), startTls, executor)

        private fun buildHandler(engine: SSLEngine, startTls: Boolean, executor: Executor?): SslHandler {
            val handler = TrackedSslHandler(engine, startTls, executor, onChannel)
            handler.handshakeFuture().addListener { f ->
                if (!f.isSuccess) return@addListener
                val channel = f.now as Channel
                val session = engine.session
                val group = negotiatedGroup((engine as BCSSLEngine).connection)
                if (group != GROUP || session.protocol != PROTOCOL) {
                    // Exécuté avant que HiveMQ ne voie la fin de la poignée de main : aucun paquet MQTT
                    // (ni le mot de passe) ne part sur un canal non hybride.
                    channel.close()
                    onRejected("échange refusé : groupe ${group ?: "illisible"}, ${session.protocol} (attendu $GROUP, $PROTOCOL)")
                    return@addListener
                }
                val peer = (session.peerCertificates.firstOrNull() as? X509Certificate)?.subjectX500Principal?.name ?: "?"
                val info = TlsHandshakeInfo(engine.peerHost ?: "?", engine.peerPort, session.protocol, session.cipherSuite, group, peer)
                session.putValue(SESSION_MARK, info)
                onHandshake(info)
            }
            return handler
        }
    }
}
