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
import java.util.concurrent.Executor
import javax.net.ssl.HostnameVerifier
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLEngine
import javax.net.ssl.SSLSessionContext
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
    val peerCn: String? = null,
    val peerNomQualifie: String? = null,
)

/**
 * TLS 1.3 **post-quantique** pour les passerelles mTLS : échange hybride `X25519MLKEM768` seul,
 * confiance limitée à l'AC épinglée de la zone + vérification du nom d'hôte (`HTTPS`).
 */
object PostQuantumTls {

    const val GROUP = "X25519MLKEM768"
    private const val SESSION_MARK = "ca.technomagniaque.agentbus.pq-handshake"
    const val PROTOCOL = "TLSv1.3"
    val CIPHER_SUITES = listOf("TLS_AES_256_GCM_SHA384", "TLS_AES_128_GCM_SHA256", "TLS_CHACHA20_POLY1305_SHA256")

    fun jsseProvider(alternateSigner: Provider?): BouncyCastleJsseProvider {
        val crypto = JcaTlsCryptoProvider().setProvider(BouncyCastleProvider())
        if (alternateSigner != null) crypto.setAlternateProvider(alternateSigner)
        return BouncyCastleJsseProvider(false, crypto)
    }

    /** [SSLContext] TLS client BC : confiance sur [trustAnchors] seules, identité client [keyManager]. */
    fun sslContext(
        trustAnchors: List<X509Certificate>,
        keyManager: X509ExtendedKeyManager?,
        provider: BouncyCastleJsseProvider,
    ): SSLContext {
        require(trustAnchors.isNotEmpty()) { "au moins une ancre de confiance est requise" }
        val trustStore = KeyStore.getInstance(KeyStore.getDefaultType()).apply {
            load(null, null)
            trustAnchors.forEachIndexed { idx, ca -> setCertificateEntry("zone-ca-$idx", ca) }
        }
        val tmf = TrustManagerFactory.getInstance("PKIX", provider).apply { init(trustStore) }
        return SSLContext.getInstance("TLS", provider).apply {
            init(keyManager?.let { arrayOf(it) }, tmf.trustManagers, SecureRandom())
        }
    }

    fun sslContext(
        trustAnchor: X509Certificate,
        keyManager: X509ExtendedKeyManager?,
        provider: BouncyCastleJsseProvider,
    ): SSLContext = sslContext(listOf(trustAnchor), keyManager, provider)

    fun nettyContext(
        sslContext: SSLContext,
        onHandshake: (TlsHandshakeInfo) -> Unit = {},
        onRejected: (String) -> Unit = {},
        onChannel: (Channel) -> Unit = {},
        verifierHote: Boolean = true,
        verifierServeur: ((X509Certificate) -> String)? = null,
    ): SslContext {
        val jdk = JdkSslContext(
            sslContext, true, CIPHER_SUITES, IdentityCipherSuiteFilter.INSTANCE,
            ApplicationProtocolConfig.DISABLED, ClientAuth.NONE, arrayOf(PROTOCOL), false,
        )
        return PqSslContext(jdk, onHandshake, onRejected, onChannel, verifierHote, verifierServeur)
    }

    /** Vérificateur fermé : refuse toute session qui n'a pas négocié [GROUP] et validé le serveur. */
    val CONFIRMED_SESSION_VERIFIER = HostnameVerifier { _, session ->
        (session?.getValue(SESSION_MARK) as? TlsHandshakeInfo)?.group == GROUP
    }

    fun restrict(engine: SSLEngine, verifierHote: Boolean = true) {
        val bc = engine as? BCSSLEngine
            ?: throw IllegalStateException("moteur TLS ${engine.javaClass.name} : Bouncy Castle JSSE attendu")
        bc.parameters = bc.parameters.apply {
            namedGroups = arrayOf(GROUP)
            earlyKeyShares = arrayOf(GROUP)
            protocols = arrayOf(PROTOCOL)
            cipherSuites = CIPHER_SUITES.toTypedArray()
            endpointIdentificationAlgorithm = if (verifierHote) "HTTPS" else null
        }
    }

    fun restrict(socket: SSLSocket, groups: Array<String> = arrayOf(GROUP)) {
        val bc = socket as BCSSLSocket
        bc.parameters = bc.parameters.apply {
            namedGroups = groups
            protocols = arrayOf(PROTOCOL)
        }
    }

    fun negotiatedGroup(connection: BCSSLConnection?): String? {
        if (connection == null) return null
        return try {
            val m = generateSequence<Class<*>>(connection.javaClass) { it.superclass }
                .firstNotNullOfOrNull { c -> c.declaredMethods.firstOrNull { it.name == "getTlsContext" && it.parameterCount == 0 } }
                ?: return null
            m.isAccessible = true
            val ctx = m.invoke(connection) as? TlsContext ?: return null
            NamedGroup.getName(ctx.securityParametersConnection.negotiatedGroup)
        } catch (_: ReflectiveOperationException) {
            null
        } catch (_: SecurityException) {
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
        private val verifierHote: Boolean,
        private val verifierServeur: ((X509Certificate) -> String)?,
    ) : SslContext() {

        override fun isClient(): Boolean = delegate.isClient
        override fun cipherSuites(): List<String> = delegate.cipherSuites()
        override fun applicationProtocolNegotiator(): ApplicationProtocolNegotiator = delegate.applicationProtocolNegotiator()
        override fun sessionContext(): SSLSessionContext = delegate.sessionContext()

        override fun newEngine(alloc: ByteBufAllocator): SSLEngine =
            delegate.newEngine(alloc).also { restrict(it, verifierHote) }

        override fun newEngine(alloc: ByteBufAllocator, peerHost: String, peerPort: Int): SSLEngine =
            delegate.newEngine(alloc, peerHost, peerPort).also { restrict(it, verifierHote) }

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
                    channel.close()
                    onRejected("échange refusé : groupe ${group ?: "illisible"}, ${session.protocol} (attendu $GROUP, $PROTOCOL)")
                    return@addListener
                }
                val peerCert = session.peerCertificates.firstOrNull() as? X509Certificate
                val peerNomQualifie = if (verifierServeur != null) {
                    if (peerCert == null) {
                        channel.close()
                        onRejected("certificat serveur absent")
                        return@addListener
                    }
                    try {
                        verifierServeur.invoke(peerCert)
                    } catch (e: Exception) {
                        channel.close()
                        onRejected("serveur MQTT refusé : ${e.message}")
                        return@addListener
                    }
                } else {
                    null
                }
                val peer = peerCert?.subjectX500Principal?.name ?: "?"
                val peerCn = peerCert?.let {
                    runCatching {
                        org.bouncycastle.asn1.x500.X500Name.getInstance(it.subjectX500Principal.encoded)
                            .getRDNs(org.bouncycastle.asn1.x500.style.BCStyle.CN)
                            .firstOrNull()?.first?.value?.toString()
                    }.getOrNull()
                }
                val info = TlsHandshakeInfo(engine.peerHost ?: "?", engine.peerPort, session.protocol, session.cipherSuite, group, peer, peerCn, peerNomQualifie)
                session.putValue(SESSION_MARK, info)
                onHandshake(info)
            }
            return handler
        }
    }
}
