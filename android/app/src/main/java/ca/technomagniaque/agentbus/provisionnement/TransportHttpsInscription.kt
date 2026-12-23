package ca.technomagniaque.agentbus.provisionnement

import ca.technomagniaque.agentbus.crypto.CertificateChainValidator
import ca.technomagniaque.agentbus.federation.IdentifiantsZone
import ca.technomagniaque.agentbus.mqtt.DualStackResolver
import ca.technomagniaque.agentbus.mqtt.HostResolver
import ca.technomagniaque.agentbus.tls.ClientIdentity
import ca.technomagniaque.agentbus.tls.ClientIdentityKeyManager
import ca.technomagniaque.agentbus.tls.PostQuantumTls
import org.bouncycastle.jce.provider.BouncyCastleProvider
import org.bouncycastle.jsse.BCExtendedSSLSession
import org.bouncycastle.jsse.BCSSLEngine
import org.bouncycastle.jsse.BCSSLSocket
import org.bouncycastle.jsse.BCX509ExtendedTrustManager
import org.bouncycastle.jsse.provider.BouncyCastleJsseProvider
import java.io.ByteArrayOutputStream
import java.io.EOFException
import java.io.IOException
import java.io.InputStream
import java.net.InetAddress
import java.net.Socket
import java.net.SocketTimeoutException
import java.net.URI
import java.security.KeyStore
import java.security.Provider
import java.security.SecureRandom
import java.security.cert.CertificateException
import java.security.cert.X509Certificate
import java.util.Date
import java.util.concurrent.TimeUnit
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLEngine
import javax.net.ssl.SSLSocket
import javax.net.ssl.TrustManagerFactory
import javax.net.ssl.X509ExtendedTrustManager

/** Réponse HTTP brute et certificat TLS du serveur observé lors de la poignée de main. */
data class ReponseHttpsBrute(
    val statutHttp: Int,
    val corpsOctets: ByteArray,
    val certificatServeurTls: X509Certificate,
)

class ReponseTropLongueException(message: String) : IOException(message)
class ServeurLentException(message: String, cause: Throwable? = null) : IOException(message, cause)
class ReponsePerdueException(message: String, cause: Throwable? = null) : IOException(message, cause)

interface TransportHttpsInscription {
    fun postOuverture(url: String, chemin: String, corpsOctets: ByteArray, maxReponseOctets: Int): ReponseHttpsBrute
    fun postPinne(
        url: String,
        chemin: String,
        corpsOctets: ByteArray,
        caCert: X509Certificate,
        maxReponseOctets: Int,
    ): ReponseHttpsBrute

    fun postMtls(
        url: String,
        chemin: String,
        corpsOctets: ByteArray,
        caCert: X509Certificate,
        identiteClient: ClientIdentity,
        alternateSigner: Provider?,
        maxReponseOctets: Int,
    ): ReponseHttpsBrute
}

/**
 * Client HTTPS TLS 1.3 (`X25519MLKEM768` par défaut) sur la pile Bouncy Castle JSSE déjà
 * embarquée, avec résolution IPv6/IPv4 ([DualStackResolver]), délai total borné et lecture
 * plafonnée à [maxReponseOctets].
 */
class ClientHttpsTls13(
    private val resolver: HostResolver = DualStackResolver.systemResolver(),
    private val delaiConnexionMs: Int = 5_000,
    private val delaiTotalMs: Long = 10_000L,
    private val groupesAutorises: Array<String> = arrayOf(PostQuantumTls.GROUP),
    private val maintenant: () -> Date = { Date() },
) : TransportHttpsInscription {

    companion object {
        private const val PORT_HTTPS_DEFAUT = 443
        private const val MAX_ENTETES_OCTETS = 16 * 1024
    }

    override fun postOuverture(
        url: String,
        chemin: String,
        corpsOctets: ByteArray,
        maxReponseOctets: Int,
    ): ReponseHttpsBrute {
        val (hote, port) = extraireHotePort(url)
        val provider = PostQuantumTls.jsseProvider(null)
        val certCapture = arrayOfNulls<X509Certificate>(1)
        val now = maintenant()
        val tm = object : X509ExtendedTrustManager() {
            private fun checkServer(chain: Array<out X509Certificate>?) {
                val leaf = chain?.firstOrNull()
                    ?: throw CertificateException("certificat serveur TLS absent")
                leaf.checkValidity(now)
                val eku = leaf.extendedKeyUsage ?: emptyList()
                if (CertificateChainValidator.OID_SERVER_AUTH !in eku) {
                    throw CertificateException("usage serverAuth absent du certificat TLS")
                }
                CertificateChainValidator.verifierSanHote(leaf, hote)
                certCapture[0] = leaf
            }

            override fun checkClientTrusted(chain: Array<out X509Certificate>?, authType: String?) =
                throw CertificateException("non applicable")
            override fun checkServerTrusted(chain: Array<out X509Certificate>?, authType: String?) =
                checkServer(chain)
            override fun checkClientTrusted(chain: Array<out X509Certificate>?, authType: String?, socket: Socket?) =
                throw CertificateException("non applicable")
            override fun checkServerTrusted(chain: Array<out X509Certificate>?, authType: String?, socket: Socket?) =
                checkServer(chain)
            override fun checkClientTrusted(chain: Array<out X509Certificate>?, authType: String?, engine: SSLEngine?) =
                throw CertificateException("non applicable")
            override fun checkServerTrusted(chain: Array<out X509Certificate>?, authType: String?, engine: SSLEngine?) =
                checkServer(chain)
            override fun getAcceptedIssuers(): Array<X509Certificate> = emptyArray()
        }
        val sslContext = SSLContext.getInstance("TLS", provider).apply {
            init(null, arrayOf(tm), SecureRandom())
        }
        val rep = executerPost(hote, port, chemin, corpsOctets, sslContext, maxReponseOctets)
        val leaf = certCapture[0] ?: rep.certificatServeurTls
        return rep.copy(certificatServeurTls = leaf)
    }

    override fun postPinne(
        url: String,
        chemin: String,
        corpsOctets: ByteArray,
        caCert: X509Certificate,
        maxReponseOctets: Int,
    ): ReponseHttpsBrute {
        val (hote, port) = extraireHotePort(url)
        val provider = PostQuantumTls.jsseProvider(null)
        val ctx = PostQuantumTls.sslContext(caCert, null, provider)
        return executerPost(hote, port, chemin, corpsOctets, ctx, maxReponseOctets)
    }

    override fun postMtls(
        url: String,
        chemin: String,
        corpsOctets: ByteArray,
        caCert: X509Certificate,
        identiteClient: ClientIdentity,
        alternateSigner: Provider?,
        maxReponseOctets: Int,
    ): ReponseHttpsBrute {
        val (hote, port) = extraireHotePort(url)
        val provider = PostQuantumTls.jsseProvider(alternateSigner)
        val km = ClientIdentityKeyManager(identiteClient, caCert.subjectX500Principal)
        val ctx = PostQuantumTls.sslContext(caCert, km, provider)
        return executerPost(hote, port, chemin, corpsOctets, ctx, maxReponseOctets)
    }

    private fun extraireHotePort(url: String): Pair<String, Int> {
        IdentifiantsZone.validerServeurHttps(url, "s")
        val uri = URI(url)
        val host = uri.host ?: throw IllegalArgumentException("hôte absent : '$url'")
        val cleanHost = host.removePrefix("[").removeSuffix("]")
        val port = if (uri.port > 0) uri.port else PORT_HTTPS_DEFAUT
        return cleanHost to port
    }

    private fun executerPost(
        hote: String,
        port: Int,
        chemin: String,
        corpsOctets: ByteArray,
        sslContext: SSLContext,
        maxReponseOctets: Int,
    ): ReponseHttpsBrute {
        val deadlineNs = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(delaiTotalMs.coerceAtLeast(200L))
        val adresses = DualStackResolver.resolveOrdered(hote, resolver)
        if (adresses.isEmpty()) throw IOException("DNS $hote : aucune adresse")

        var derniereErreur: IOException? = null
        for (addr in adresses) {
            val restantMs = TimeUnit.NANOSECONDS.toMillis(deadlineNs - System.nanoTime()).coerceAtLeast(1L)
            if (System.nanoTime() >= deadlineNs) {
                throw ServeurLentException("délai total dépassé ($delaiTotalMs ms)")
            }
            val sock = Socket()
            try {
                val target = DualStackResolver.targetSocketAddress(
                    ca.technomagniaque.agentbus.mqtt.Endpoint(hote, port, mutualTls = true, label = "inscription"),
                    addr,
                )
                sock.connect(target, minOf(delaiConnexionMs, restantMs.toInt()))
                val tls = sslContext.socketFactory.createSocket(sock, hote, port, true) as SSLSocket
                tls.use { s ->
                    val bc = s as BCSSLSocket
                    bc.parameters = bc.parameters.apply {
                        namedGroups = groupesAutorises
                        earlyKeyShares = groupesAutorises
                        protocols = arrayOf(PostQuantumTls.PROTOCOL)
                        cipherSuites = PostQuantumTls.CIPHER_SUITES.toTypedArray()
                        endpointIdentificationAlgorithm = "HTTPS"
                    }
                    mettreSoTimeout(s, deadlineNs)
                    s.startHandshake()
                    val group = PostQuantumTls.negotiatedGroup(bc.connection)
                    if (s.session.protocol != PostQuantumTls.PROTOCOL || group !in groupesAutorises) {
                        throw IOException("TLS insuffisant : ${s.session.protocol}, groupe $group")
                    }
                    val peerCert = s.session.peerCertificates.firstOrNull() as? X509Certificate
                        ?: throw IOException("certificat TLS du serveur absent")
                    CertificateChainValidator.verifierSanHote(peerCert, hote)

                    val hostHeader = if (hote.contains(':')) {
                        if (port == PORT_HTTPS_DEFAUT) "[$hote]" else "[$hote]:$port"
                    } else {
                        if (port == PORT_HTTPS_DEFAUT) hote else "$hote:$port"
                    }
                    val entetesReq = (
                        "POST $chemin HTTP/1.1\r\n" +
                            "Host: $hostHeader\r\n" +
                            "Content-Type: application/json\r\n" +
                            "Content-Length: ${corpsOctets.size}\r\n" +
                            "Connection: close\r\n\r\n"
                        ).toByteArray(Charsets.US_ASCII)
                    val out = s.outputStream
                    out.write(entetesReq)
                    out.write(corpsOctets)
                    out.flush()

                    return lireReponseHttp(s, s.inputStream, peerCert, deadlineNs, maxReponseOctets)
                }
            } catch (e: ReponseTropLongueException) {
                throw e
            } catch (e: ServeurLentException) {
                throw e
            } catch (e: SocketTimeoutException) {
                throw ServeurLentException("serveur lent : délai de réponse dépassé", e)
            } catch (e: ReponsePerdueException) {
                throw e
            } catch (e: IOException) {
                runCatching { sock.close() }
                derniereErreur = e
            }
        }
        throw derniereErreur ?: IOException("connexion HTTPS impossible vers $hote:$port")
    }

    private fun mettreSoTimeout(s: Socket, deadlineNs: Long) {
        val ms = TimeUnit.NANOSECONDS.toMillis(deadlineNs - System.nanoTime())
        if (ms <= 0L) throw ServeurLentException("serveur lent : délai total dépassé")
        s.soTimeout = ms.coerceAtMost(Int.MAX_VALUE.toLong()).toInt()
    }

    private fun lireReponseHttp(
        s: Socket,
        input: InputStream,
        peerCert: X509Certificate,
        deadlineNs: Long,
        maxReponseOctets: Int,
    ): ReponseHttpsBrute {
        val bufEntetes = ByteArrayOutputStream()
        var seqFin = 0
        while (bufEntetes.size() <= MAX_ENTETES_OCTETS) {
            mettreSoTimeout(s, deadlineNs)
            val b = try {
                input.read()
            } catch (e: SocketTimeoutException) {
                throw ServeurLentException("serveur lent pendant les en-têtes HTTP", e)
            }
            if (b < 0) {
                if (bufEntetes.size() == 0) {
                    throw ReponsePerdueException("connexion fermée avant toute réponse HTTP")
                }
                throw ReponsePerdueException("réponse HTTP tronquée dans les en-têtes")
            }
            bufEntetes.write(b)
            seqFin = when (seqFin) {
                0, 2 -> if (b == '\r'.code) seqFin + 1 else 0
                1 -> if (b == '\n'.code) 2 else if (b == '\r'.code) 1 else 0
                3 -> if (b == '\n'.code) 4 else if (b == '\r'.code) 1 else 0
                else -> 0
            }
            if (seqFin == 4) break
        }
        if (seqFin != 4) throw ReponseTropLongueException("en-têtes HTTP trop volumineux")

        val lignes = bufEntetes.toString(Charsets.ISO_8859_1.name()).split("\r\n")
        val ligneStatut = lignes.firstOrNull().orEmpty()
        val partsStatut = ligneStatut.split(' ', limit = 3)
        val statut = partsStatut.getOrNull(1)?.toIntOrNull()
            ?: throw ReponsePerdueException("ligne de statut HTTP invalide : '$ligneStatut'")

        var contentLength: Int? = null
        var chunked = false
        for (l in lignes.drop(1)) {
            if (l.isEmpty()) break
            val sep = l.indexOf(':')
            if (sep <= 0) continue
            val nom = l.substring(0, sep).trim().lowercase()
            val valStr = l.substring(sep + 1).trim()
            when (nom) {
                "content-length" -> {
                    val lenLong = valStr.toLongOrNull()
                        ?: throw IOException("en-tête Content-Length invalide : '$valStr'")
                    if (lenLong < 0) throw IOException("Content-Length négatif")
                    if (lenLong > maxReponseOctets) {
                        throw ReponseTropLongueException("réponse annoncée trop longue ($lenLong > $maxReponseOctets octets)")
                    }
                    contentLength = lenLong.toInt()
                }
                "transfer-encoding" -> if (valStr.contains("chunked", ignoreCase = true)) chunked = true
            }
        }
        if (chunked) throw IOException("Transfer-Encoding chunked non pris en charge par le protocole")

        val corps = ByteArrayOutputStream()
        val tmp = ByteArray(4096)
        if (contentLength != null) {
            var restant = contentLength
            while (restant > 0) {
                mettreSoTimeout(s, deadlineNs)
                val n = try {
                    input.read(tmp, 0, minOf(tmp.size, restant))
                } catch (e: SocketTimeoutException) {
                    throw ServeurLentException("serveur lent pendant la lecture du corps", e)
                }
                if (n < 0) throw ReponsePerdueException("réponse HTTP tronquée (${corps.size()} / $contentLength octets)")
                corps.write(tmp, 0, n)
                restant -= n
            }
        } else {
            while (true) {
                mettreSoTimeout(s, deadlineNs)
                val n = try {
                    input.read(tmp)
                } catch (e: SocketTimeoutException) {
                    throw ServeurLentException("serveur lent pendant la lecture du corps", e)
                }
                if (n < 0) break
                if (corps.size() + n > maxReponseOctets) {
                    throw ReponseTropLongueException("réponse HTTP dépassant $maxReponseOctets octets")
                }
                corps.write(tmp, 0, n)
            }
        }
        return ReponseHttpsBrute(statut, corps.toByteArray(), peerCert)
    }
}
