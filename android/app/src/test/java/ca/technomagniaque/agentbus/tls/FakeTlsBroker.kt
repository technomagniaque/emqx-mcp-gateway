package ca.technomagniaque.agentbus.tls

import org.bouncycastle.jce.provider.BouncyCastleProvider
import org.bouncycastle.jsse.BCSSLSocket
import org.bouncycastle.jsse.provider.BouncyCastleJsseProvider
import org.bouncycastle.tls.crypto.impl.jcajce.JcaTlsCryptoProvider
import java.io.Closeable
import java.io.InputStream
import java.io.OutputStream
import java.net.InetAddress
import java.net.SocketTimeoutException
import java.security.cert.X509Certificate
import java.util.concurrent.CompletableFuture
import javax.net.ssl.KeyManagerFactory
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLServerSocket
import javax.net.ssl.SSLSocket
import javax.net.ssl.TrustManagerFactory

/**
 * Faux broker TLS (Bouncy Castle JSSE, serveur) : accepte **une** connexion, fait la poignée de main
 * TLS 1.3 avec les [groups] donnés (et certificat client exigé si [needClientAuth]), note le groupe
 * négocié et le sujet du client, lit le début du premier paquet MQTT puis ferme.
 */
class FakeTlsBroker(
    pki: TestPki,
    server: TestPki.Issued,
    private val groups: Array<String>,
    private val needClientAuth: Boolean = true,
    bindAddress: InetAddress = InetAddress.getLoopbackAddress(),
    private val sendConnack: Boolean = false,
    private val postConnackHook: ((InputStream, OutputStream) -> Unit)? = null,
    clientCa: TestPki = pki,
) : Closeable {

    data class Result(val group: String?, val clientSubject: String?, val firstBytes: ByteArray)

    companion object {
        fun encodeVbi(value: Int): ByteArray {
            val out = mutableListOf<Byte>()
            var x = value
            do {
                var encodedByte = x % 128
                x /= 128
                if (x > 0) encodedByte = encodedByte or 128
                out += encodedByte.toByte()
            } while (x > 0)
            return out.toByteArray()
        }

        fun mqtt5PublishPacket(topic: String, payload: ByteArray, qos: Int = 0, packetId: Int = 1): ByteArray {
            val topicBytes = topic.toByteArray(Charsets.UTF_8)
            val vh = java.io.ByteArrayOutputStream()
            vh.write((topicBytes.size ushr 8) and 0xff)
            vh.write(topicBytes.size and 0xff)
            vh.write(topicBytes)
            if (qos > 0) {
                vh.write((packetId ushr 8) and 0xff)
                vh.write(packetId and 0xff)
            }
            vh.write(0x00) // MQTT 5 properties length = 0
            vh.write(payload)
            val body = vh.toByteArray()
            val fixedType = 0x30 or ((qos and 0x03) shl 1)
            val out = java.io.ByteArrayOutputStream()
            out.write(fixedType)
            out.write(encodeVbi(body.size))
            out.write(body)
            return out.toByteArray()
        }
    }

    private val password = "test".toCharArray()
    private val provider = BouncyCastleJsseProvider(false, JcaTlsCryptoProvider().setProvider(BouncyCastleProvider()))
    private val socket: SSLServerSocket
    val result = CompletableFuture<Result>()
    val port: Int get() = socket.localPort

    init {
        val kmf = KeyManagerFactory.getInstance("PKIX", provider).apply { init(pki.keyStore(server, password), password) }
        val tmf = TrustManagerFactory.getInstance("PKIX", provider).apply { init(clientCa.trustStore()) }
        val ctx = SSLContext.getInstance("TLS", provider).apply { init(kmf.keyManagers, tmf.trustManagers, null) }
        socket = ctx.serverSocketFactory.createServerSocket(0, 1, bindAddress) as SSLServerSocket
        Thread({ serve() }, "faux-broker").apply { isDaemon = true }.start()
    }

    private fun serve() {
        try {
            (socket.accept() as SSLSocket).use { s ->
                PostQuantumTls.restrict(s, groups)
                if (needClientAuth) s.needClientAuth = true
                s.soTimeout = 5000
                s.startHandshake()
                val group = PostQuantumTls.negotiatedGroup((s as BCSSLSocket).connection)
                val client = (s.session.peerCertificatesOrNull()?.firstOrNull() as? X509Certificate)?.subjectX500Principal?.name
                val buf = ByteArray(1024)
                val n = try { s.inputStream.read(buf) } catch (_: SocketTimeoutException) { -1 }
                if (sendConnack && n > 0) {
                    // MQTT 5 CONNACK (succès, 0 propriété) : permet à BusClient de valider le vainqueur Happy Eyeballs.
                    s.outputStream.write(byteArrayOf(0x20, 0x03, 0x00, 0x00, 0x00))
                    s.outputStream.flush()
                    if (postConnackHook != null) {
                        postConnackHook.invoke(s.inputStream, s.outputStream)
                    } else {
                        Thread.sleep(500L)
                    }
                }
                result.complete(Result(group, client, if (n > 0) buf.copyOf(n) else ByteArray(0)))
            }
        } catch (e: Exception) {
            result.completeExceptionally(e)
        }
    }

    private fun javax.net.ssl.SSLSession.peerCertificatesOrNull() =
        try { peerCertificates } catch (_: javax.net.ssl.SSLPeerUnverifiedException) { null }

    override fun close() = socket.close()
}
