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
import org.bouncycastle.tls.AlertDescription
import org.bouncycastle.tls.TlsFatalAlert
import org.bouncycastle.tls.TlsFatalAlertReceived
import org.bouncycastle.tls.TlsNoCloseNotifyException
import java.io.ByteArrayOutputStream
import java.io.EOFException
import java.io.IOException
import java.io.InputStream
import java.net.InetAddress
import java.net.Socket
import java.net.SocketException
import java.net.SocketTimeoutException
import java.net.URI
import java.security.KeyStore
import java.security.Provider
import java.security.SecureRandom
import java.security.cert.CertificateException
import java.security.cert.X509Certificate
import java.util.Date
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.TimeUnit
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLEngine
import javax.net.ssl.SSLException
import javax.net.ssl.SSLPeerUnverifiedException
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
class SecuriteTlsException(
    message: String,
    cause: Throwable? = null,
    val protocoleInsuffisant: Boolean = false,
) : IOException(message, cause)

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

    fun postMtlsMultiAc(
        url: String,
        chemin: String,
        corpsOctets: ByteArray,
        autoritesServeur: List<X509Certificate>,
        identiteClient: ClientIdentity,
        alternateSigner: Provider?,
        maxReponseOctets: Int,
    ): ReponseHttpsBrute = postMtls(
        url = url,
        chemin = chemin,
        corpsOctets = corpsOctets,
        caCert = autoritesServeur.first(),
        identiteClient = identiteClient,
        alternateSigner = alternateSigner,
        maxReponseOctets = maxReponseOctets,
    )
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
    private val creerSocket: (InetAddress) -> Socket = { Socket() },
) : TransportHttpsInscription {

    companion object {
        private const val PORT_HTTPS_DEFAUT = 443
        private val ALERTES_CERTIFICAT_TLS = setOf(
            AlertDescription.bad_certificate,
            AlertDescription.unsupported_certificate,
            AlertDescription.certificate_revoked,
            AlertDescription.certificate_expired,
            AlertDescription.certificate_unknown,
            AlertDescription.unknown_ca,
            AlertDescription.bad_certificate_status_response,
            AlertDescription.bad_certificate_hash_value,
            AlertDescription.certificate_required,
        )
        private val ALERTES_PROTOCOLE_TLS = setOf(
            AlertDescription.handshake_failure,
            AlertDescription.protocol_version,
            AlertDescription.insufficient_security,
            AlertDescription.inappropriate_fallback,
            AlertDescription.illegal_parameter,
            AlertDescription.decrypt_error,
        )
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
    ): ReponseHttpsBrute = postMtlsMultiAc(
        url = url,
        chemin = chemin,
        corpsOctets = corpsOctets,
        autoritesServeur = listOf(caCert),
        identiteClient = identiteClient,
        alternateSigner = alternateSigner,
        maxReponseOctets = maxReponseOctets,
    )

    override fun postMtlsMultiAc(
        url: String,
        chemin: String,
        corpsOctets: ByteArray,
        autoritesServeur: List<X509Certificate>,
        identiteClient: ClientIdentity,
        alternateSigner: Provider?,
        maxReponseOctets: Int,
    ): ReponseHttpsBrute {
        val (hote, port) = extraireHotePort(url)
        val provider = PostQuantumTls.jsseProvider(alternateSigner)
        val km = ClientIdentityKeyManager(
            identiteClient,
            autoritesServeur.map { it.subjectX500Principal },
        )
        val ctx = PostQuantumTls.sslContext(autoritesServeur, km, provider)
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

    private data class ConnexionTlsPrete(
        val socket: SSLSocket,
        val peerCert: X509Certificate,
    )

    private fun executerPost(
        hote: String,
        port: Int,
        chemin: String,
        corpsOctets: ByteArray,
        sslContext: SSLContext,
        maxReponseOctets: Int,
    ): ReponseHttpsBrute {
        val deadlineNs = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(delaiTotalMs.coerceAtLeast(200L))
        val erreursParAdresse = CopyOnWriteArrayList<Throwable>()
        val phaseConnexion = DualStackResolver.connectHappyEyeballs<ConnexionTlsPrete>(
            host = hote,
            resolver = resolver,
            attemptDelayMs = DualStackResolver.RESOLUTION_DELAY_MS,
            attemptTimeoutMs = delaiTotalMs.coerceAtLeast(200L),
            onDiscard = { perte -> runCatching { perte.socket.close() } },
        ) { addr, isCancelled, registerCancel ->
            if (isCancelled()) return@connectHappyEyeballs null to "annulé"
            val restantMs = TimeUnit.NANOSECONDS.toMillis(deadlineNs - System.nanoTime())
            if (restantMs <= 0L) {
                val err = SocketTimeoutException("délai dépassé")
                erreursParAdresse += err
                return@connectHappyEyeballs null to (err.message ?: "délai dépassé")
            }
            val sock = creerSocket(addr)
            registerCancel { runCatching { sock.close() } }
            try {
                val target = DualStackResolver.targetSocketAddress(
                    ca.technomagniaque.agentbus.mqtt.Endpoint(hote, port, mutualTls = true, label = "inscription"),
                    addr,
                )
                sock.connect(target, minOf(delaiConnexionMs.coerceAtLeast(50), restantMs.toInt()))
                if (isCancelled()) {
                    runCatching { sock.close() }
                    return@connectHappyEyeballs null to "annulé"
                }
                val tls = sslContext.socketFactory.createSocket(sock, hote, port, true) as SSLSocket
                registerCancel { runCatching { tls.close() } }
                val bc = tls as BCSSLSocket
                bc.parameters = bc.parameters.apply {
                    namedGroups = groupesAutorises
                    earlyKeyShares = groupesAutorises
                    protocols = arrayOf(PostQuantumTls.PROTOCOL)
                    cipherSuites = PostQuantumTls.CIPHER_SUITES.toTypedArray()
                    endpointIdentificationAlgorithm = "HTTPS"
                }
                val remHandshake = TimeUnit.NANOSECONDS.toMillis(deadlineNs - System.nanoTime())
                if (remHandshake <= 0L) {
                    runCatching { tls.close() }
                    val err = SocketTimeoutException("délai dépassé avant TLS")
                    erreursParAdresse += err
                    return@connectHappyEyeballs null to (err.message ?: "délai dépassé avant TLS")
                }
                tls.soTimeout = remHandshake.coerceAtMost(Int.MAX_VALUE.toLong()).toInt()
                tls.startHandshake()
                val group = PostQuantumTls.negotiatedGroup(bc.connection)
                if (tls.session.protocol != PostQuantumTls.PROTOCOL || group !in groupesAutorises) {
                    runCatching { tls.close() }
                    val err = SecuriteTlsException(
                        "TLS insuffisant : ${tls.session.protocol}, groupe $group",
                        protocoleInsuffisant = true,
                    )
                    erreursParAdresse += err
                    return@connectHappyEyeballs null to (err.message ?: "TLS insuffisant")
                }
                val peerCert = tls.session.peerCertificates.firstOrNull() as? X509Certificate
                    ?: run {
                        runCatching { tls.close() }
                        val err = SecuriteTlsException(
                            "certificat TLS du serveur absent",
                            SSLPeerUnverifiedException("certificat TLS du serveur absent"),
                        )
                        erreursParAdresse += err
                        return@connectHappyEyeballs null to (err.message ?: "certificat TLS absent")
                    }
                CertificateChainValidator.verifierSanHote(peerCert, hote)
                ConnexionTlsPrete(tls, peerCert) to null
            } catch (e: Exception) {
                runCatching { sock.close() }
                if (!isCancelled()) {
                    val sec = classifierSecuriteTls(e)
                    val conservee: Throwable = when {
                        e is SecuriteTlsException -> e
                        sec != null -> SecuriteTlsException(
                            message = e.message ?: e.javaClass.simpleName,
                            cause = e,
                            protocoleInsuffisant = sec.protocoleInsuffisant,
                        )
                        else -> e
                    }
                    erreursParAdresse += conservee
                }
                null to "${e.javaClass.simpleName}: ${e.message}"
            }
        }

        val gagnante = when (phaseConnexion) {
            is DualStackResolver.AttemptResult.Connected -> phaseConnexion.value
            is DualStackResolver.AttemptResult.Failed -> {
                val resume = phaseConnexion.summary()
                val errSecurite = erreursParAdresse.filterIsInstance<SecuriteTlsException>().firstOrNull()
                if (errSecurite != null) {
                    throw errSecurite
                }
                val errTimeout = erreursParAdresse.filterIsInstance<SocketTimeoutException>().firstOrNull()
                if (errTimeout != null) {
                    throw ServeurLentException("serveur lent : $resume", errTimeout)
                }
                throw IOException("connexion HTTPS impossible vers $hote:$port : $resume", erreursParAdresse.firstOrNull())
            }
        }

        return gagnante.socket.use { s ->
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
            try {
                lireReponseHttp(s, s.inputStream, gagnante.peerCert, deadlineNs, maxReponseOctets)
            } catch (e: ReponseTropLongueException) {
                throw e
            } catch (e: ServeurLentException) {
                throw e
            } catch (e: ReponsePerdueException) {
                throw e
            } catch (e: SocketTimeoutException) {
                throw ServeurLentException("serveur lent : délai de réponse dépassé", e)
            } catch (e: IOException) {
                classifierSecuriteTls(e)?.let { sec ->
                    throw SecuriteTlsException(
                        message = e.message ?: e.javaClass.simpleName,
                        cause = e,
                        protocoleInsuffisant = sec.protocoleInsuffisant,
                    )
                }
                // La requête ayant déjà été envoyée (flush), une coupure de socket rend la réponse perdue (A37).
                throw ReponsePerdueException("connexion coupée après envoi de la demande", e)
            }
        }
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

    private data class ClassificationSecuriteTls(val protocoleInsuffisant: Boolean)

    private fun classifierSecuriteTls(t: Throwable?): ClassificationSecuriteTls? {
        var cur = t
        var depth = 0
        while (cur != null && depth < 16) {
            when (cur) {
                is SecuriteTlsException -> return ClassificationSecuriteTls(cur.protocoleInsuffisant)
                is CertificateException,
                is CertificateChainValidator.InvalidCertificateException,
                is SSLPeerUnverifiedException -> return ClassificationSecuriteTls(protocoleInsuffisant = false)
                is TlsFatalAlertReceived -> when (cur.alertDescription) {
                    in ALERTES_CERTIFICAT_TLS -> return ClassificationSecuriteTls(protocoleInsuffisant = false)
                    in ALERTES_PROTOCOLE_TLS -> return ClassificationSecuriteTls(protocoleInsuffisant = true)
                }
                is TlsFatalAlert -> if (cur.alertDescription in ALERTES_CERTIFICAT_TLS) {
                    return ClassificationSecuriteTls(protocoleInsuffisant = false)
                }
            }
            cur = cur.cause
            depth++
        }
        return null
    }
}
