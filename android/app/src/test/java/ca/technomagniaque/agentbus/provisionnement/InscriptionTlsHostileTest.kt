package ca.technomagniaque.agentbus.provisionnement

import ca.technomagniaque.agentbus.bus.CanonicalJson
import ca.technomagniaque.agentbus.crypto.CertificateChainValidator
import ca.technomagniaque.agentbus.crypto.KeyAliases
import ca.technomagniaque.agentbus.crypto.NiveauMaterielCle
import ca.technomagniaque.agentbus.crypto.Pkcs10CsrBuilder
import ca.technomagniaque.agentbus.federation.MaZone
import ca.technomagniaque.agentbus.federation.TypeControleur
import ca.technomagniaque.agentbus.mqtt.HostResolver
import ca.technomagniaque.agentbus.tls.ClientIdentity
import ca.technomagniaque.agentbus.tls.FakeStrongBox
import ca.technomagniaque.agentbus.tls.PostQuantumTls
import ca.technomagniaque.agentbus.tls.TestPki
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.asn1.x509.BasicConstraints
import org.bouncycastle.asn1.x509.ExtendedKeyUsage
import org.bouncycastle.asn1.x509.Extension
import org.bouncycastle.asn1.x509.GeneralName
import org.bouncycastle.asn1.x509.GeneralNames
import org.bouncycastle.asn1.x509.KeyPurposeId
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder
import org.bouncycastle.pkcs.PKCS10CertificationRequest
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayOutputStream
import java.math.BigInteger
import java.net.InetAddress
import java.security.KeyPair
import java.security.PublicKey
import java.security.SecureRandom
import java.security.Signature
import java.security.cert.X509Certificate
import java.time.Clock
import java.time.Duration
import java.time.Instant
import java.time.ZoneOffset
import java.util.Base64
import java.util.Date
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import javax.net.ssl.KeyManagerFactory
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLServerSocket
import javax.net.ssl.SSLSocket
import javax.net.ssl.TrustManagerFactory

/**
 * Essais bout en bout du client d'inscription (§ 7) contre un vrai serveur TLS 1.3 local
 * (`X25519MLKEM768` + mTLS) en IPv4 et IPv6, incluant tous les cas hostiles.
 */
class InscriptionTlsHostileTest {

    enum class CasHostile {
        AUCUN,
        MAUVAISE_PREUVE,
        MAUVAISE_AC_TLS,
        NONCE_REJOUE,
        REPONSE_TROP_LONGUE,
        REPONSE_PERDUE_UNE_FOIS,
        SERVEUR_LENT,
        IDENTIFIANT_SUSPENDU_AU_RENOUVELLEMENT,
    }

    private val serveurs = mutableListOf<ServeurInscriptionLocal>()

    @After
    fun fermer() {
        serveurs.forEach { runCatching { it.close() } }
    }

    private class FauxFournisseurClesTls(
        override val identiteMachine: String,
    ) : FournisseurClesInscription {
        val pairs = linkedMapOf<String, KeyPair>()
        val chaines = linkedMapOf<String, Array<X509Certificate>>()
        val pkiAttest = TestPki("Android Attest Test", "Attest")

        override fun existe(alias: String) = pairs.containsKey(alias)
        override fun estInvalidee(alias: String) = false
        override fun estCertifieeEnService(alias: String) = (chaines[alias]?.size ?: 0) >= 2
        override fun assurerCleMaterielle(alias: String, defi: ByteArray): NiveauMaterielCle {
            if (!estCertifieeEnService(alias)) pairs[alias] = TestPki.ecKeyPair()
            return NiveauMaterielCle.STRONGBOX
        }
        override fun niveauMateriel(alias: String) = if (pairs.containsKey(alias)) NiveauMaterielCle.STRONGBOX else null
        override fun construireCsrPem(alias: String): String {
            val kp = pairs.getValue(alias)
            val sig = Signature.getInstance("SHA256withECDSA").apply { initSign(kp.private) }
            return Pkcs10CsrBuilder.toPem(Pkcs10CsrBuilder.buildDer(KeyAliases.commonName(identiteMachine, alias), kp.public, sig))
        }
        override fun clePublique(alias: String): PublicKey = pairs.getValue(alias).public
        override fun certificatActuel(alias: String) = chaines[alias]?.firstOrNull()
        override fun importerChaine(alias: String, chaine: Array<X509Certificate>) { chaines[alias] = chaine }

        fun identiteClient(alias: String): ClientIdentity = ClientIdentity(
            alias = alias,
            privateKey = { FakeStrongBox.OpaqueKey(pairs.getValue(alias).private) },
            chain = { chaines.getValue(alias) },
        )
    }

    private class ServeurInscriptionLocal(
        val bindAddress: InetAddress,
        val pki: TestPki = TestPki("Zone Hostile CA", "Org Hostile"),
        val tlsAcExterne: TestPki? = null,
        val code: String = "ABCDEFGHJKMNPQRS",
        val machine: String = "mobile-g.r2",
        val ou: String = "serveur-g",
        val now: Instant = Instant.now().truncatedTo(java.time.temporal.ChronoUnit.SECONDS),
        var hostile: CasHostile = CasHostile.AUCUN,
        val pertesInscrireAvantReponse: Int = 0,
        val sanDnsOverride: String? = null,
        val groupesServeur: Array<String> = arrayOf(PostQuantumTls.GROUP),
    ) : AutoCloseable {
        val cle = InvitationCrypto.deriverCle(code)
        val cleTemoin = run {
            val spec = javax.crypto.spec.PBEKeySpec(
                code.substring(4).toCharArray(),
                "agentbus-temoin-v1:${code.take(4)}".toByteArray(Charsets.UTF_8),
                InvitationCrypto.ITERATIONS,
                256,
            )
            try {
                javax.crypto.SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256").generateSecret(spec).encoded
            } finally {
                spec.clearPassword()
            }
        }
        val requetesInscrireRecues = CopyOnWriteArrayList<ByteArray>()
        private val perteEffectuee = AtomicBoolean(false)
        private val pertesInscrireRestantes = AtomicInteger(pertesInscrireAvantReponse)
        @Volatile private var premiereDemandeInscrire: ByteArray? = null
        private val socket: SSLServerSocket
        val port: Int get() = socket.localPort
        private val defi = ByteArray(32) { 42 }
        private val pkiTLS = tlsAcExterne ?: pki

        init {
            val srv = emettreServeurSanIp(pkiTLS)
            val ks = pkiTLS.keyStore(srv, "p".toCharArray())
            val provider = PostQuantumTls.jsseProvider(null)
            val kmf = KeyManagerFactory.getInstance("PKIX", provider).apply {
                init(ks, "p".toCharArray())
            }
            val ts = pki.trustStore()
            val tmf = TrustManagerFactory.getInstance("PKIX", provider).apply {
                init(ts)
            }
            val ctx = SSLContext.getInstance("TLS", provider).apply {
                init(kmf.keyManagers, tmf.trustManagers, SecureRandom())
            }
            socket = ctx.serverSocketFactory.createServerSocket(0, 16, bindAddress) as SSLServerSocket
            socket.wantClientAuth = true

            Thread({
                while (!socket.isClosed) {
                    val client = try { socket.accept() as SSLSocket } catch (_: Exception) { break }
                    Thread({ traiterConnexion(client) }, "test-tls-req").apply { isDaemon = true }.start()
                }
            }, "test-tls-srv").apply { isDaemon = true }.start()
        }

        private fun emettreServeurSanIp(pkiRef: TestPki): TestPki.Issued {
            val kp = TestPki.ecKeyPair()
            val nowMs = System.currentTimeMillis()
            val builder = JcaX509v3CertificateBuilder(
                X500Name.getInstance(pkiRef.caCert.subjectX500Principal.encoded),
                BigInteger(64, SecureRandom()),
                Date(nowMs - 60_000L),
                Date(nowMs + 86_400_000L),
                X500Name("CN=inscription, O=${pkiRef.organisation}"),
                kp.public,
            ).apply {
                addExtension(Extension.basicConstraints, true, BasicConstraints(false))
                addExtension(Extension.extendedKeyUsage, false, ExtendedKeyUsage(KeyPurposeId.id_kp_serverAuth))
                addExtension(
                    Extension.subjectAlternativeName,
                    false,
                    GeneralNames(
                        if (sanDnsOverride != null) {
                            arrayOf(GeneralName(GeneralName.dNSName, sanDnsOverride))
                        } else {
                            arrayOf(
                                GeneralName(GeneralName.dNSName, "localhost"),
                                GeneralName(GeneralName.iPAddress, "127.0.0.1"),
                                GeneralName(GeneralName.iPAddress, "::1"),
                            )
                        }
                    ),
                )
            }
            val signer = JcaContentSignerBuilder("SHA256withECDSA").build(pkiRef.caKeys.private)
            val cert = JcaX509CertificateConverter().getCertificate(builder.build(signer))
            return TestPki.Issued(kp, cert)
        }

        private fun traiterConnexion(s: SSLSocket) {
            s.use { sock ->
                PostQuantumTls.restrict(sock, groupesServeur)
                sock.wantClientAuth = true
                sock.startHandshake()
                val inp = sock.inputStream
                val headerBuf = ByteArrayOutputStream()
                var state = 0
                while (state < 4) {
                    val b = inp.read()
                    if (b < 0) return
                    headerBuf.write(b)
                    state = when (state) {
                        0, 2 -> if (b == '\r'.code) state + 1 else 0
                        1 -> if (b == '\n'.code) 2 else 0
                        3 -> if (b == '\n'.code) 4 else 0
                        else -> 0
                    }
                }
                val entetes = headerBuf.toString(Charsets.ISO_8859_1.name()).split("\r\n")
                val path = entetes.first().split(' ')[1]
                val contentLength = entetes.firstOrNull { it.lowercase().startsWith("content-length:") }
                    ?.substringAfter(':')?.trim()?.toInt() ?: 0
                val body = inp.readNBytes(contentLength)

                if (hostile == CasHostile.SERVEUR_LENT) {
                    Thread.sleep(700L)
                    return
                }

                when (path) {
                    ClientInscription.ROUTE_OUVRIR -> repondreOuvrir(sock, body)
                    ClientInscription.ROUTE_INSCRIRE -> repondreInscrire(sock, body)
                    ClientInscription.ROUTE_RENOUVELER -> repondreRenouveler(sock)
                    else -> ecrireHttp(sock, 404, """{"erreur":"requete_invalide","message":"route inconnue"}""".toByteArray())
                }
            }
        }

        private fun repondreOuvrir(sock: SSLSocket, body: ByteArray) {
            if (hostile == CasHostile.REPONSE_TROP_LONGUE) {
                val gros = ByteArray(ClientInscription.MAX_OUVRIR_OCTETS + 512) { 'a'.code.toByte() }
                ecrireHttp(sock, 200, gros)
                return
            }
            val req = CanonicalJson.parseStrictObject(String(body, Charsets.UTF_8))
            val nonce = if (hostile == CasHostile.NONCE_REJOUE) {
                Base64.getEncoder().encodeToString(ByteArray(32) { 99 })
            } else req["nonce"] as String
            val ctrlGroupe = if (ou == "principal") null else "claude@$ou"
            val (confJson, sceauB64) = TestPki.confianceScelleePourTest(
                codeInvitation = code,
                organisation = "org-hostile",
                zone = "zone-hostile",
                controleur = "claude@serveur-test",
                criticite = "standard",
                caAppareils = pki.caCert,
                controleurGroupe = ctrlGroupe,
            )
            val corps = CanonicalJson.compact(
                linkedMapOf(
                    "id" to code.take(4),
                    "nonce" to nonce,
                    "defi" to Base64.getEncoder().encodeToString(defi),
                    "expire" to now.plus(Duration.ofHours(2)).toString(),
                    "type" to "telephone",
                    "machine" to machine,
                    "ca_pem" to CertificateChainValidator.toPem(listOf(pki.caCert)),
                    "zone" to "zone-hostile",
                    "nom_zone" to "Zone Test",
                    "organisation" to "org-hostile",
                    "nom_organisation" to "Org Test",
                    "criticite" to "standard",
                    "controleur" to "claude@serveur-test",
                    "controleur_groupe" to ctrlGroupe,
                    "acces" to listOf(linkedMapOf("hote" to "gw.exemple.org", "port" to 8883, "chemin" to "WAN_SANS_VPN", "priorite" to 1)),
                    "attestations" to listOf("android"),
                    "roles" to listOf("tls", "ordres"),
                    "confiance" to confJson,
                    "sceau" to sceauB64,
                )
            )
            val preuve = InvitationCrypto.preuveServeur(cle, corps).also {
                if (hostile == CasHostile.MAUVAISE_PREUVE) it[0] = (it[0].toInt() xor 0xFF).toByte()
            }
            val env = CanonicalJson.compact(
                linkedMapOf("corps" to corps, "preuve" to Base64.getEncoder().encodeToString(preuve))
            )
            ecrireHttp(sock, 200, env.toByteArray(Charsets.UTF_8))
        }

        private var lastTlsKey: PublicKey? = null
        private var lastOrdresKey: PublicKey? = null

        private fun repondreInscrire(sock: SSLSocket, body: ByteArray) {
            requetesInscrireRecues += body.copyOf()
            val premiere = synchronized(this) {
                val prev = premiereDemandeInscrire
                if (prev == null) {
                    premiereDemandeInscrire = body.copyOf()
                    null
                } else {
                    prev
                }
            }
            if (pertesInscrireAvantReponse > 0 && premiere != null && !premiere.contentEquals(body)) {
                ecrireHttp(sock, 404, """{"erreur":"invitation_inconnue","message":"code brûlé pour une autre demande"}""".toByteArray())
                return
            }
            if (hostile == CasHostile.REPONSE_PERDUE_UNE_FOIS && perteEffectuee.compareAndSet(false, true)) {
                // Ferme la socket sans répondre après réception complète -> déclenche ReponsePerdueException côté client.
                return
            }
            if (pertesInscrireRestantes.getAndDecrement() > 0) {
                // Ferme la socket sans répondre après réception (code brûlé côté serveur, réponse perdue).
                return
            }
            val outer = CanonicalJson.parseStrictObject(String(body, Charsets.UTF_8))
            val temoinB64 = outer["temoin"] as? String
            if (outer.keys != setOf("corps", "preuve", "temoin") || temoinB64.isNullOrEmpty()) {
                ecrireHttp(sock, 400, """{"erreur":"requete_invalide","message":"champ temoin obligatoire"}""".toByteArray())
                return
            }
            val corpsBrut = outer["corps"] as String
            val macTemoin = javax.crypto.Mac.getInstance("HmacSHA256").apply {
                init(javax.crypto.spec.SecretKeySpec(cleTemoin, "HmacSHA256"))
            }
            val temoinAttendu = macTemoin.doFinal("agentbus-temoin-v1\n$corpsBrut".toByteArray(Charsets.UTF_8))
            val temoinRecu = try { Base64.getDecoder().decode(temoinB64) } catch (_: Exception) { byteArrayOf() }
            if (!java.security.MessageDigest.isEqual(temoinAttendu, temoinRecu)) {
                ecrireHttp(sock, 403, """{"erreur":"preuve_invalide","message":"témoin d'inscription invalide"}""".toByteArray())
                return
            }
            val corps = CanonicalJson.parseStrictObject(corpsBrut)
            val cles = corps["cles"] as List<*>
            val tlsMap = cles[0] as Map<*, *>
            val csrPem = tlsMap["csr_pem"] as String
            val der = Base64.getDecoder().decode(
                csrPem.replace("-----BEGIN CERTIFICATE REQUEST-----", "")
                    .replace("-----END CERTIFICATE REQUEST-----", "")
                    .replace("\n", "").replace("\r", "").trim()
            )
            val csr = PKCS10CertificationRequest(der)
            val pubTls = org.bouncycastle.openssl.jcajce.JcaPEMKeyConverter()
                .setProvider(org.bouncycastle.jce.provider.BouncyCastleProvider())
                .getPublicKey(csr.subjectPublicKeyInfo)
            val ordresMap = cles[1] as Map<*, *>
            val ordresAttPem = (ordresMap["attestation"] as Map<*, *>)["donnees"] as String
            val certAttOrdres = CertificateChainValidator.parsePem(
                ordresAttPem.substringBefore("-----END CERTIFICATE-----").plus("-----END CERTIFICATE-----\n").toByteArray()
            )
            lastTlsKey = pubTls
            lastOrdresKey = certAttOrdres.publicKey
            ecrireCerts(sock, pubTls, certAttOrdres.publicKey, dureeJours = 30)
        }

        private fun repondreRenouveler(sock: SSLSocket) {
            val clientCert = sock.session.peerCertificates.firstOrNull() as? X509Certificate
            if (clientCert == null) {
                ecrireHttp(sock, 403, """{"erreur":"appareil_revoque","message":"certificat absent"}""".toByteArray())
                return
            }
            if (hostile == CasHostile.IDENTIFIANT_SUSPENDU_AU_RENOUVELLEMENT) {
                ecrireHttp(sock, 403, """{"erreur":"identifiant_suspendu","message":"suspendu"}""".toByteArray())
                return
            }
            ecrireCerts(sock, lastTlsKey!!, lastOrdresKey!!, dureeJours = 90)
        }

        private fun ecrireCerts(sock: SSLSocket, pubTls: PublicKey, pubOrdres: PublicKey, dureeJours: Long) {
            val leafTls = ProtocoleInscriptionTest.emettreAvecOu(pki, "telephone-$machine", ou, pubTls, dureeJours)
            val leafOrdres = ProtocoleInscriptionTest.emettreAvecOu(pki, "telephone-$machine-ordres", ou, pubOrdres, dureeJours)
            val rep = CanonicalJson.compact(
                linkedMapOf(
                    "machine" to machine,
                    "ca_pem" to CertificateChainValidator.toPem(listOf(pki.caCert)),
                    "certificats" to linkedMapOf(
                        "tls" to CertificateChainValidator.toPem(listOf(leafTls)),
                        "ordres" to CertificateChainValidator.toPem(listOf(leafOrdres)),
                    ),
                    "expire" to leafTls.notAfter.toInstant().toString(),
                )
            )
            ecrireHttp(sock, 200, rep.toByteArray(Charsets.UTF_8))
        }

        private fun ecrireHttp(sock: SSLSocket, statut: Int, corps: ByteArray) {
            val header = "HTTP/1.1 $statut OK\r\nContent-Type: application/json\r\nContent-Length: ${corps.size}\r\nConnection: close\r\n\r\n"
            val out = sock.outputStream
            out.write(header.toByteArray(Charsets.US_ASCII))
            out.write(corps)
            out.flush()
        }

        override fun close() = socket.close()
    }

    private fun clientPourTests(
        clesMap: MutableMap<String, FauxFournisseurClesTls>,
        delaiTotalMs: Long = 5_000L,
        clock: Clock = Clock.systemUTC(),
        planifies: MutableList<String> = mutableListOf(),
    ): ClientInscription {
        val getF: (String) -> FauxFournisseurClesTls = { m -> clesMap.getOrPut(m) { FauxFournisseurClesTls(m) } }
        val attest: (String) -> FournisseurAttestationAppareil = { m ->
            object : FournisseurAttestationAppareil {
                override val genre = AndroidAttestationAppareil.GENRE_ANDROID
                override fun preparerAttestation(alias: String): AttestationAppareil {
                    val f = getF(m)
                    val kp = f.pairs.getValue(alias)
                    val cert = ProtocoleInscriptionTest.emettreAvecOu(f.pkiAttest, KeyAliases.commonName(m, alias), "android", kp.public)
                    return AttestationAppareil(genre, CertificateChainValidator.toPem(listOf(cert, f.pkiAttest.caCert)))
                }
            }
        }
        val transport = ClientHttpsTls13(
            resolver = HostResolver { h -> listOf(InetAddress.getByName(h)) },
            delaiConnexionMs = 2_000,
            delaiTotalMs = delaiTotalMs,
        )
        return ClientInscription(
            transport = transport,
            fournisseurClesParMachine = getF,
            fournisseurAttestationParMachine = attest,
            planificateur = object : PlanificateurRenouvellement {
                override fun planifier(alias: String, declencherA: Instant) { planifies += alias }
                override fun annuler(alias: String) { planifies.remove(alias) }
            },
            clock = clock,
            alternateSigner = FakeStrongBox.provider,
        )
    }

    @Test
    fun parcoursCompletTls13Ipv4EtIpv6AvecRenouvellementSilencieuxEtSuspendu() {
        for (bind in listOf(InetAddress.getByName("127.0.0.1"), InetAddress.getByName("::1"))) {
            val srv = ServeurInscriptionLocal(bindAddress = bind).also { serveurs += it }
            val hostLien = if (bind.hostAddress.contains(':')) "[::1]" else "127.0.0.1"
            val lien = LienInvitation(
                serveurUrl = "https://$hostLien:${srv.port}",
                code = srv.code,
                empreinteAc = CertificateChainValidator.sha256Certificat(srv.pki.caCert),
            )
            val clesMap = mutableMapOf<String, FauxFournisseurClesTls>()
            val planifies = mutableListOf<String>()
            val client = clientPourTests(clesMap, planifies = planifies)

            val ouv = client.ouvrir(lien)
            assertTrue("IP $hostLien : ouvrir attendu Pret, reçu $ouv", ouv is ResultatOuverture.Pret)
            val ouverte = (ouv as ResultatOuverture.Pret).ouverte
            assertEquals("mobile-g.r2", ouverte.identifiantMachine)
            assertEquals("telephone-mobile-g.r2", ouverte.cnTls)

            var zone: MaZone? = null
            val ins = client.inscrire(ouverte, "Pixel", {}, { zone = it })
            assertTrue("IP $hostLien : inscrire attendu Inscrit, reçu $ins", ins is ResultatInscriptionReseau.Inscrit)
            assertNotNull(zone)
            val z = zone!!
            assertEquals(TypeControleur.SOUS_CONTROLEUR, z.groupe.typeControleur)
            assertEquals("serveur-g", z.groupe.groupeId)

            val f = clesMap.getValue("mobile-g.r2")
            val serialInitial = f.certificatActuel(z.aliasCleTls)!!.serialNumber
            val pubInitiale = f.clePublique(z.aliasCleTls).encoded

            // Renouvellement silencieux mTLS (certificats initiaux à 30 j < 45 j)
            val ren = client.renouvelerSiNecessaire(z, f.identiteClient(z.aliasCleTls), z.confianceLocale())
            assertTrue("renouveler attendu AJour(renouvele=true), reçu $ren", ren is ResultatRenouvellement.AJour && ren.renouvele)
            assertTrue(serialInitial != f.certificatActuel(z.aliasCleTls)!!.serialNumber)
            assertTrue("mêmes clés publiques sans CSR au renouvellement", pubInitiale.contentEquals(f.clePublique(z.aliasCleTls).encoded))

            // Cas identifiant_suspendu au renouvellement : garde les clés et la zone intactes, replanifie plus tard
            srv.hostile = CasHostile.IDENTIFIANT_SUSPENDU_AU_RENOUVELLEMENT
            val clesClientAvance = clientPourTests(
                clesMap,
                clock = Clock.fixed(Instant.now().plus(Duration.ofDays(60)), ZoneOffset.UTC),
                planifies = planifies,
            )
            planifies.clear()
            val susp = clesClientAvance.renouvelerSiNecessaire(z, f.identiteClient(z.aliasCleTls), z.confianceLocale())
            assertTrue("identifiant_suspendu attendu, reçu $susp", susp is ResultatRenouvellement.Suspendu)
            assertTrue(f.existe(z.aliasCleTls))
            assertTrue(planifies.isNotEmpty())
        }
    }

    @Test
    fun casHostilesTls13RefusesEtReponsePerdueReessayeAOctetPres() {
        val addr4 = InetAddress.getByName("127.0.0.1")

        // 1) Mauvaise preuve serveur
        val sPreuve = ServeurInscriptionLocal(addr4, hostile = CasHostile.MAUVAISE_PREUVE).also { serveurs += it }
        val rPreuve = clientPourTests(mutableMapOf()).ouvrir(
            LienInvitation("https://127.0.0.1:${sPreuve.port}", sPreuve.code)
        )
        assertEquals("serveur_non_prouve", (rPreuve as ResultatOuverture.Refus).erreur.code)

        // 2) Mauvaise AC (MITM : corps HMAC authentique mais cert TLS signé par une autre AC)
        val autrePki = TestPki("AC Pirate", "Pirate")
        val sAc = ServeurInscriptionLocal(addr4, tlsAcExterne = autrePki).also { serveurs += it }
        val rAc = clientPourTests(mutableMapOf()).ouvrir(
            LienInvitation("https://127.0.0.1:${sAc.port}", sAc.code)
        )
        assertEquals("ac_invalide", (rAc as ResultatOuverture.Refus).erreur.code)

        // 3) Nonce rejoué
        val sNonce = ServeurInscriptionLocal(addr4, hostile = CasHostile.NONCE_REJOUE).also { serveurs += it }
        val rNonce = clientPourTests(mutableMapOf()).ouvrir(
            LienInvitation("https://127.0.0.1:${sNonce.port}", sNonce.code)
        )
        assertEquals("nonce_invalide", (rNonce as ResultatOuverture.Refus).erreur.code)

        // 4) Réponse trop longue (> 64 Kio)
        val sLong = ServeurInscriptionLocal(addr4, hostile = CasHostile.REPONSE_TROP_LONGUE).also { serveurs += it }
        val rLong = clientPourTests(mutableMapOf()).ouvrir(
            LienInvitation("https://127.0.0.1:${sLong.port}", sLong.code)
        )
        assertEquals("reponse_trop_longue", (rLong as ResultatOuverture.Refus).erreur.code)

        // 5) Serveur lent -> timeout borné
        val sLent = ServeurInscriptionLocal(addr4, hostile = CasHostile.SERVEUR_LENT).also { serveurs += it }
        val rLent = clientPourTests(mutableMapOf(), delaiTotalMs = 250L).ouvrir(
            LienInvitation("https://127.0.0.1:${sLent.port}", sLent.code)
        )
        assertEquals("delai_depasse", (rLent as ResultatOuverture.Refus).erreur.code)

        // 6) Réponse perdue -> même requête à l'octet près et inscription réussie
        val sPerte = ServeurInscriptionLocal(addr4, hostile = CasHostile.REPONSE_PERDUE_UNE_FOIS).also { serveurs += it }
        val clesMap = mutableMapOf<String, FauxFournisseurClesTls>()
        val clientPerte = clientPourTests(clesMap)
        val ouvPerte = (clientPerte.ouvrir(
            LienInvitation("https://127.0.0.1:${sPerte.port}", sPerte.code)
        ) as ResultatOuverture.Pret).ouverte
        val resPerte = clientPerte.inscrire(ouvPerte, "Pixel", {}, {})
        assertTrue("après perte de réponse, réessai identique doit réussir : $resPerte", resPerte is ResultatInscriptionReseau.Inscrit)
        assertEquals(2, sPerte.requetesInscrireRecues.size)
        assertTrue(
            "la demande réessayée doit être strictement identique à l'octet près",
            sPerte.requetesInscrireRecues[0].contentEquals(sPerte.requetesInscrireRecues[1]),
        )
    }

    @Test
    fun a37_troisPertesPuisNouvelAppuiRejoindreReenvoieExactementLesMemesOctets() {
        val addr4 = InetAddress.getByName("127.0.0.1")
        val srv = ServeurInscriptionLocal(addr4, pertesInscrireAvantReponse = 3).also { serveurs += it }
        val realTransport = ClientHttpsTls13(
            resolver = HostResolver { listOf(addr4) },
            delaiConnexionMs = 2_000,
            delaiTotalMs = 5_000L,
        )
        val clesMap = mutableMapOf<String, FauxFournisseurClesTls>()
        val getF: (String) -> FauxFournisseurClesTls = { m -> clesMap.getOrPut(m) { FauxFournisseurClesTls(m) } }
        val attest: (String) -> FournisseurAttestationAppareil = { m ->
            object : FournisseurAttestationAppareil {
                override val genre = AndroidAttestationAppareil.GENRE_ANDROID
                override fun preparerAttestation(alias: String): AttestationAppareil {
                    val f = getF(m)
                    val cert = ProtocoleInscriptionTest.emettreAvecOu(
                        f.pkiAttest,
                        KeyAliases.commonName(m, alias),
                        "android",
                        f.pairs.getValue(alias).public,
                    )
                    return AttestationAppareil(genre, CertificateChainValidator.toPem(listOf(cert, f.pkiAttest.caCert)))
                }
            }
        }
        val client = ClientInscription(
            transport = realTransport,
            fournisseurClesParMachine = getF,
            fournisseurAttestationParMachine = attest,
            planificateur = object : PlanificateurRenouvellement {
                override fun planifier(alias: String, declencherA: Instant) = Unit
                override fun annuler(alias: String) = Unit
            },
            alternateSigner = FakeStrongBox.provider,
        )
        val ctrl = ControleurInvitation(client)
        val lien = "https://site.example/join#d=" + Base64.getUrlEncoder().withoutPadding().encodeToString(
            CanonicalJson.compact(
                linkedMapOf("v" to 2, "s" to "https://127.0.0.1:${srv.port}", "c" to srv.code)
            ).toByteArray(Charsets.UTF_8)
        )
        assertTrue(ctrl.ouvrirLien(lien) is ResultatOuvertureControleur.ApercuPret)

        // 1er appui sur « Rejoindre » : 2 essais perdus (coupure socket après envoi) -> reseau_indisponible sans effacer les octets
        val r1 = ctrl.confirmerRejoindre("Pixel", {}, {})
        assertTrue("1er appui avec 3 pertes doit échouer sans brûler localement l'invitation : $r1", r1 is ResultatRejoindreControleur.Echec)
        assertEquals("reseau_indisponible", (r1 as ResultatRejoindreControleur.Echec).explication.code)

        // 2e appui sur « Rejoindre » : 3e essai encore perdu, 4e essai passe avec les EXACTEMENT mêmes octets
        val r2 = ctrl.confirmerRejoindre("Pixel", {}, {})
        assertTrue("A37 : le second appui doit renvoyer exactement les mêmes octets et réussir : $r2", r2 is ResultatRejoindreControleur.Inscrit)
        assertEquals(4, srv.requetesInscrireRecues.size)
        val temoinsVus = srv.requetesInscrireRecues.map { CanonicalJson.parseStrictObject(String(it, Charsets.UTF_8))["temoin"] as? String }
        assertNotNull("A37/temoin : le témoin doit être présent dans /v1/invitation/inscrire", temoinsVus[0])
        for (i in 1 until srv.requetesInscrireRecues.size) {
            assertTrue(
                "A37 : tentative #$i doit être identique octet pour octet à la tentative #0",
                srv.requetesInscrireRecues[0].contentEquals(srv.requetesInscrireRecues[i]),
            )
            assertEquals("le témoin doit rester identique après perte", temoinsVus[0], temoinsVus[i])
        }

        // Rotation / redémarrage en cours d'attente -> message clair demandant une nouvelle invitation (aucune écriture disque)
        val ctrlApresRedemarrage = ControleurInvitation(client)
        assertTrue(ctrlApresRedemarrage.ouvrirLien(lien) is ResultatOuvertureControleur.ApercuPret)
        val etatSauve = ctrlApresRedemarrage.etatASauvegarder()
        val ctrlRecree = ControleurInvitation(client)
        ctrlRecree.restaurerEtat(etatSauve)
        val rApres = ctrlRecree.confirmerRejoindre("Pixel", {}, {})
        assertTrue("après redémarrage/rotation, confirmerRejoindre doit demander une nouvelle invitation", rApres is ResultatRejoindreControleur.AucuneInvitation)
        assertEquals(ControleurInvitation.MESSAGE_ROUVRIR_APRES_ROTATION, (rApres as ResultatRejoindreControleur.AucuneInvitation).message)
    }

    @Test
    fun a38_premiereAdresseMuetteConnectTimeoutPasseALaSecondeAdresse() {
        val addrOk = InetAddress.getByName("127.0.0.1")
        val srv = ServeurInscriptionLocal(addrOk).also { serveurs += it }
        // Adresse #1 muette qui bloque jusqu'au SocketTimeoutException du connect(), puis 127.0.0.1
        val addrMuette = InetAddress.getByName("2001:db8::1")
        val requetesSurMuette = AtomicBoolean(false)
        val clientTransport = ClientHttpsTls13(
            resolver = HostResolver { listOf(addrMuette, addrOk) },
            delaiConnexionMs = 150,
            delaiTotalMs = 3_000L,
            creerSocket = { addr ->
                if (addr == addrMuette) {
                    object : java.net.Socket() {
                        override fun connect(endpoint: java.net.SocketAddress?, timeout: Int) {
                            Thread.sleep(minOf(timeout.toLong(), 150L))
                            throw java.net.SocketTimeoutException("connect timed out")
                        }
                        override fun getOutputStream() = run {
                            requetesSurMuette.set(true)
                            super.getOutputStream()
                        }
                    }
                } else {
                    java.net.Socket()
                }
            },
        )
        val clesMap = mutableMapOf<String, FauxFournisseurClesTls>()
        val getF: (String) -> FauxFournisseurClesTls = { m -> clesMap.getOrPut(m) { FauxFournisseurClesTls(m) } }
        val attest: (String) -> FournisseurAttestationAppareil = { m ->
            object : FournisseurAttestationAppareil {
                override val genre = AndroidAttestationAppareil.GENRE_ANDROID
                override fun preparerAttestation(alias: String): AttestationAppareil {
                    val f = getF(m)
                    val cert = ProtocoleInscriptionTest.emettreAvecOu(
                        f.pkiAttest, KeyAliases.commonName(m, alias), "android", f.pairs.getValue(alias).public
                    )
                    return AttestationAppareil(genre, CertificateChainValidator.toPem(listOf(cert, f.pkiAttest.caCert)))
                }
            }
        }
        val client = ClientInscription(
            transport = clientTransport,
            fournisseurClesParMachine = getF,
            fournisseurAttestationParMachine = attest,
            planificateur = object : PlanificateurRenouvellement {
                override fun planifier(alias: String, declencherA: Instant) = Unit
                override fun annuler(alias: String) = Unit
            },
            alternateSigner = FakeStrongBox.provider,
        )
        val ouv = client.ouvrir(LienInvitation("https://localhost:${srv.port}", srv.code))
        assertTrue("A38 : si la 1re adresse est muette au connect(), la 2e doit prendre le relais : $ouv", ouv is ResultatOuverture.Pret)
        assertFalse("A38 : la requête HTTP ne doit jamais être écrite sur la 1re adresse muette", requetesSurMuette.get())
    }

    @Test
    fun partie1_temoinObligatoireEtRefusSiAbsentOuFaux() {
        val addr4 = InetAddress.getByName("127.0.0.1")
        val srv = ServeurInscriptionLocal(addr4).also { serveurs += it }
        val transport = ClientHttpsTls13(
            resolver = HostResolver { listOf(addr4) },
            delaiConnexionMs = 2_000,
            delaiTotalMs = 5_000L,
        )
        val clesMap = mutableMapOf<String, FauxFournisseurClesTls>()
        val getF: (String) -> FauxFournisseurClesTls = { m -> clesMap.getOrPut(m) { FauxFournisseurClesTls(m) } }
        val attest: (String) -> FournisseurAttestationAppareil = { m ->
            object : FournisseurAttestationAppareil {
                override val genre = AndroidAttestationAppareil.GENRE_ANDROID
                override fun preparerAttestation(alias: String): AttestationAppareil {
                    val f = getF(m)
                    val cert = ProtocoleInscriptionTest.emettreAvecOu(
                        f.pkiAttest, KeyAliases.commonName(m, alias), "android", f.pairs.getValue(alias).public
                    )
                    return AttestationAppareil(genre, CertificateChainValidator.toPem(listOf(cert, f.pkiAttest.caCert)))
                }
            }
        }
        val client = ClientInscription(
            transport = transport,
            fournisseurClesParMachine = getF,
            fournisseurAttestationParMachine = attest,
            planificateur = object : PlanificateurRenouvellement {
                override fun planifier(alias: String, declencherA: Instant) = Unit
                override fun annuler(alias: String) = Unit
            },
            alternateSigner = FakeStrongBox.provider,
        )
        val url = "https://127.0.0.1:${srv.port}"
        val ouv = (client.ouvrir(LienInvitation(url, srv.code)) as ResultatOuverture.Pret).ouverte
        val resOk = client.inscrire(ouv, "Pixel", {}, {})
        assertTrue("l'inscription réelle avec témoin doit réussir : $resOk", resOk is ResultatInscriptionReseau.Inscrit)

        val chargeValide = CanonicalJson.parseStrictObject(String(srv.requetesInscrireRecues.last(), Charsets.UTF_8))
        assertEquals(setOf("corps", "preuve", "temoin"), chargeValide.keys)

        // 1) Sans témoin -> 400 requete_invalide
        val sansTemoin = CanonicalJson.compact(
            linkedMapOf("corps" to chargeValide["corps"], "preuve" to chargeValide["preuve"])
        ).toByteArray(Charsets.UTF_8)
        val rSans = transport.postPinne(url, ClientInscription.ROUTE_INSCRIRE, sansTemoin, srv.pki.caCert, 65536)
        assertEquals(400, rSans.statutHttp)
        assertTrue(String(rSans.corpsOctets, Charsets.UTF_8).contains("requete_invalide"))

        // 2) Avec faux témoin -> 403 preuve_invalide
        val fauxTemoin = Base64.getEncoder().encodeToString(ByteArray(32) { 0x5A })
        val avecFauxTemoin = CanonicalJson.compact(
            linkedMapOf("corps" to chargeValide["corps"], "preuve" to chargeValide["preuve"], "temoin" to fauxTemoin)
        ).toByteArray(Charsets.UTF_8)
        val rFaux = transport.postPinne(url, ClientInscription.ROUTE_INSCRIRE, avecFauxTemoin, srv.pki.caCert, 65536)
        assertEquals(403, rFaux.statutHttp)
        assertTrue(String(rFaux.corpsOctets, Charsets.UTF_8).contains("preuve_invalide"))
    }

    @Test
    fun a40_erreursSecuriteTlsSansConseilReessayerEtRepliBonneAdresse() {
        val addr4 = InetAddress.getByName("127.0.0.1")

        fun creerClient(
            resolver: HostResolver = HostResolver { listOf(addr4) },
            creerSocket: (InetAddress) -> java.net.Socket = { java.net.Socket() },
        ): Pair<ClientInscription, ClientHttpsTls13> {
            val transport = ClientHttpsTls13(
                resolver = resolver,
                delaiConnexionMs = 2_000,
                delaiTotalMs = 5_000L,
                creerSocket = creerSocket,
            )
            val clesMap = mutableMapOf<String, FauxFournisseurClesTls>()
            val getF: (String) -> FauxFournisseurClesTls = { m -> clesMap.getOrPut(m) { FauxFournisseurClesTls(m) } }
            val attest: (String) -> FournisseurAttestationAppareil = { m ->
                object : FournisseurAttestationAppareil {
                    override val genre = AndroidAttestationAppareil.GENRE_ANDROID
                    override fun preparerAttestation(alias: String): AttestationAppareil {
                        val f = getF(m)
                        val cert = ProtocoleInscriptionTest.emettreAvecOu(
                            f.pkiAttest, KeyAliases.commonName(m, alias), "android", f.pairs.getValue(alias).public
                        )
                        return AttestationAppareil(genre, CertificateChainValidator.toPem(listOf(cert, f.pkiAttest.caCert)))
                    }
                }
            }
            return ClientInscription(
                transport = transport,
                fournisseurClesParMachine = getF,
                fournisseurAttestationParMachine = attest,
                planificateur = object : PlanificateurRenouvellement {
                    override fun planifier(alias: String, declencherA: Instant) = Unit
                    override fun annuler(alias: String) = Unit
                },
                alternateSigner = FakeStrongBox.provider,
            ) to transport
        }

        // 1) Mauvaise AC sur postPinne (certificat TLS émis par une autre AC que celle épinglée) -> ac_invalide sans conseil de réessayer
        val autreAc = TestPki("AC Pirate A40", "Pirate")
        val srvBonAc = ServeurInscriptionLocal(addr4).also { serveurs += it }
        val srvMauvaiseAc = ServeurInscriptionLocal(addr4, tlsAcExterne = autreAc).also { serveurs += it }
        val (clientAc, transportAc) = creerClient()
        val lienAc = LienInvitation("https://127.0.0.1:${srvBonAc.port}", srvBonAc.code)
        val ouvAc = (clientAc.ouvrir(lienAc) as ResultatOuverture.Pret).ouverte
        // Redirige la phase épinglée /inscrire vers le serveur présentant l'AC pirate
        val ouvVersPirate = ouvAc.copy(lien = lienAc.copy(serveurUrl = "https://127.0.0.1:${srvMauvaiseAc.port}"))
        val resAc = clientAc.inscrire(ouvVersPirate, "Pixel", {}, {})
        assertTrue("A40 mauvaise AC doit refuser : $resAc", resAc is ResultatInscriptionReseau.Refus)
        val expAc = (resAc as ResultatInscriptionReseau.Refus).erreur
        assertEquals("ac_invalide", expAc.code)
        assertFalse("A40 mauvaise AC : ne doit pas conseiller de réessayer (${expAc.texteComplet})", expAc.conserverClesEtReessayer)
        assertFalse("A40 mauvaise AC : aucun conseil 'réessayez'", expAc.texteComplet.contains("réessay", ignoreCase = true))
        val causeAc = runCatching {
            transportAc.postPinne("https://127.0.0.1:${srvMauvaiseAc.port}", ClientInscription.ROUTE_INSCRIRE, byteArrayOf(1), srvBonAc.pki.caCert, 1024)
        }.exceptionOrNull()
        assertTrue("A40 : l'exception d'origine doit être une SecuriteTlsException typée : $causeAc", causeAc is SecuriteTlsException)
        assertNotNull("A40 : la cause d'origine TLS doit être conservée", causeAc?.cause)

        // 2) Mauvais nom (SAN différent de localhost) -> erreur sécurité sans conseil de réessayer
        val srvMauvaisNom = ServeurInscriptionLocal(addr4, sanDnsOverride = "autre-hote.exemple").also { serveurs += it }
        val (clientNom, _) = creerClient()
        val resNom = clientNom.ouvrir(LienInvitation("https://localhost:${srvMauvaisNom.port}", srvMauvaisNom.code))
        assertTrue("A40 mauvais SAN doit refuser : $resNom", resNom is ResultatOuverture.Refus)
        val expNom = (resNom as ResultatOuverture.Refus).erreur
        assertFalse("A40 mauvais nom : ne doit pas être reseau_indisponible ($expNom)", expNom.code == "reseau_indisponible")
        assertFalse("A40 mauvais nom : pas de conserverClesEtReessayer", expNom.conserverClesEtReessayer)
        assertFalse("A40 mauvais nom : aucun conseil 'réessayez'", expNom.texteComplet.contains("réessay", ignoreCase = true))

        // 3) TLS sans échange hybride (serveur secp256r1 seul, client X25519MLKEM768) -> erreur sécurité sans conseil de réessayer
        val srvSansHybride = ServeurInscriptionLocal(addr4, groupesServeur = arrayOf("secp256r1")).also { serveurs += it }
        val (clientTls, _) = creerClient()
        val resTls = clientTls.ouvrir(LienInvitation("https://127.0.0.1:${srvSansHybride.port}", srvSansHybride.code))
        assertTrue("A40 TLS sans hybride doit refuser : $resTls", resTls is ResultatOuverture.Refus)
        val expTls = (resTls as ResultatOuverture.Refus).erreur
        assertFalse("A40 TLS sans hybride : ne doit pas être reseau_indisponible ($resTls)", expTls.code == "reseau_indisponible")
        assertFalse("A40 TLS sans hybride : pas de conserverClesEtReessayer", expTls.conserverClesEtReessayer)
        assertFalse("A40 TLS sans hybride : aucun conseil 'réessayez'", expTls.texteComplet.contains("réessay", ignoreCase = true))

        // 4) Une adresse mauvaise (SAN invalide) suivie d'une bonne adresse -> la bonne gagne
        val srvBon = ServeurInscriptionLocal(addr4).also { serveurs += it }
        val addrMauvaise = InetAddress.getByName("127.0.0.2")
        val addrBonne = InetAddress.getByName("127.0.0.1")
        val (clientMixte, _) = creerClient(
            resolver = HostResolver { listOf(addrMauvaise, addrBonne) },
            creerSocket = { addr ->
                object : java.net.Socket() {
                    override fun connect(endpoint: java.net.SocketAddress, timeout: Int) {
                        val portCible = if (addr == addrMauvaise) srvMauvaisNom.port else srvBon.port
                        super.connect(java.net.InetSocketAddress(InetAddress.getByName("127.0.0.1"), portCible), timeout)
                    }
                }
            },
        )
        val resMixte = clientMixte.ouvrir(LienInvitation("https://localhost:${srvBon.port}", srvBon.code))
        assertTrue("A40 : la bonne adresse doit gagner face à une adresse mauvaise : $resMixte", resMixte is ResultatOuverture.Pret)
    }

    @Test
    fun a42_coupureHandshakeSansCloseNotifyEtPortailCaptifConserventDemandeEtClassementExact() {
        val addr4 = InetAddress.getByName("127.0.0.1")

        // 1) Coupure brutale pendant la poignée de main TLS (accept() -> close()) : erreur réseau, PAS sécurité
        val srvBrut = java.net.ServerSocket(0, 8, addr4)
        val threadBrut = Thread {
            while (!srvBrut.isClosed) {
                val c = try { srvBrut.accept() } catch (_: Exception) { break }
                runCatching { c.close() }
            }
        }.apply { isDaemon = true; start() }
        val transportDirect = ClientHttpsTls13(
            resolver = HostResolver { listOf(addr4) },
            delaiConnexionMs = 2_000,
            delaiTotalMs = 3_000L,
        )
        try {
            val exHandshake = runCatching {
                transportDirect.postOuverture("https://127.0.0.1:${srvBrut.localPort}", ClientInscription.ROUTE_OUVRIR, byteArrayOf(1), 1024)
            }.exceptionOrNull()
            assertNotNull(exHandshake)
            assertFalse("A42 : une coupure handshake ne doit pas lever SecuriteTlsException : $exHandshake", exHandshake is SecuriteTlsException)
        } finally {
            runCatching { srvBrut.close() }
            threadBrut.join(500)
        }

        // 2) Coupure après envoi sans close_notify -> reseau_indisponible (ReponsePerdueException), puis même requête réussit
        val srvBon = ServeurInscriptionLocal(addr4, pertesInscrireAvantReponse = 1).also { serveurs += it }
        val autrePki = TestPki("Portail Captif A42", "Portail")
        val srvCaptif = ServeurInscriptionLocal(addr4, tlsAcExterne = autrePki).also { serveurs += it }

        var urlActuelle = "https://127.0.0.1:${srvBon.port}"
        val requetesVues = mutableListOf<ByteArray>()
        val transportSwitch = object : TransportHttpsInscription {
            override fun postOuverture(url: String, chemin: String, corpsOctets: ByteArray, maxReponseOctets: Int) =
                transportDirect.postOuverture(urlActuelle, chemin, corpsOctets, maxReponseOctets)

            override fun postPinne(url: String, chemin: String, corpsOctets: ByteArray, caCert: X509Certificate, maxReponseOctets: Int): ReponseHttpsBrute {
                requetesVues += corpsOctets.copyOf()
                return transportDirect.postPinne(urlActuelle, chemin, corpsOctets, caCert, maxReponseOctets)
            }

            override fun postMtls(url: String, chemin: String, corpsOctets: ByteArray, caCert: X509Certificate, identiteClient: ClientIdentity, alternateSigner: java.security.Provider?, maxReponseOctets: Int) =
                transportDirect.postMtls(urlActuelle, chemin, corpsOctets, caCert, identiteClient, alternateSigner, maxReponseOctets)
        }

        val clesMap = mutableMapOf<String, FauxFournisseurClesTls>()
        val getF: (String) -> FauxFournisseurClesTls = { m -> clesMap.getOrPut(m) { FauxFournisseurClesTls(m) } }
        val attest: (String) -> FournisseurAttestationAppareil = { m ->
            object : FournisseurAttestationAppareil {
                override val genre = AndroidAttestationAppareil.GENRE_ANDROID
                override fun preparerAttestation(alias: String): AttestationAppareil {
                    val f = getF(m)
                    val cert = ProtocoleInscriptionTest.emettreAvecOu(
                        f.pkiAttest, KeyAliases.commonName(m, alias), "android", f.pairs.getValue(alias).public
                    )
                    return AttestationAppareil(genre, CertificateChainValidator.toPem(listOf(cert, f.pkiAttest.caCert)))
                }
            }
        }
        val client = ClientInscription(
            transport = transportSwitch,
            fournisseurClesParMachine = getF,
            fournisseurAttestationParMachine = attest,
            planificateur = object : PlanificateurRenouvellement {
                override fun planifier(alias: String, declencherA: Instant) = Unit
                override fun annuler(alias: String) = Unit
            },
            alternateSigner = FakeStrongBox.provider,
        )
        val ouv = (client.ouvrir(LienInvitation(urlActuelle, srvBon.code)) as ResultatOuverture.Pret).ouverte

        // 1er appui : le bon serveur reçoit /inscrire (code brûlé!) et coupe sans réponse (1re perte),
        // puis au 2e essai interne un portail captif présente un autre certificat -> ac_invalide !
        // L'erreur ac_invalide NE DOIT PAS effacer demandeEnAttente :
        val srvPortailSocket = object : java.net.Socket() {}
        assertNotNull(srvPortailSocket)
        urlActuelle = "https://127.0.0.1:${srvBon.port}"
        val client1Essai = ClientInscription(
            transport = object : TransportHttpsInscription by transportSwitch {
                var appels = 0
                override fun postPinne(url: String, chemin: String, corpsOctets: ByteArray, caCert: X509Certificate, maxReponseOctets: Int): ReponseHttpsBrute {
                    appels++
                    requetesVues += corpsOctets.copyOf()
                    if (appels == 1) {
                        // 1er essai : vrai serveur coupe sans close_notify après réception
                        return transportDirect.postPinne("https://127.0.0.1:${srvBon.port}", chemin, corpsOctets, caCert, maxReponseOctets)
                    }
                    // 2e essai : portail captif intercepte avec autre AC
                    return transportDirect.postPinne("https://127.0.0.1:${srvCaptif.port}", chemin, corpsOctets, caCert, maxReponseOctets)
                }
            },
            fournisseurClesParMachine = getF,
            fournisseurAttestationParMachine = attest,
            planificateur = object : PlanificateurRenouvellement {
                override fun planifier(alias: String, declencherA: Instant) = Unit
                override fun annuler(alias: String) = Unit
            },
            alternateSigner = FakeStrongBox.provider,
        )
        val ouvSwitch = (client1Essai.ouvrir(LienInvitation("https://127.0.0.1:${srvBon.port}", srvBon.code)) as ResultatOuverture.Pret).ouverte
        // Essai 1 : perte réseau sur vrai serveur
        val rPerte = client1Essai.inscrire(ouvSwitch, "Pixel", {}, {}, maxEssaisPerte = 1)
        assertEquals("reseau_indisponible", (rPerte as ResultatInscriptionReseau.Refus).erreur.code)
        // Essai 2 : portail captif avec autre AC -> ac_invalide sans effacer demandeEnAttente
        val rCaptif = client1Essai.inscrire(ouvSwitch, "Pixel", {}, {}, maxEssaisPerte = 1)
        assertEquals("ac_invalide", (rCaptif as ResultatInscriptionReseau.Refus).erreur.code)
        assertNotNull("A42 : demandeEnAttente ne doit JAMAIS être effacée sur ac_invalide/TLS", ouvSwitch.demandeEnAttente)

        // Retour au vrai serveur au 3e essai -> mêmes octets à l'octet près et succès !
        val rOk = client.inscrire(ouvSwitch, "Pixel", {}, {})
        assertTrue("A42 : le retour sur le vrai serveur doit renvoyer exactement les mêmes octets et réussir : $rOk", rOk is ResultatInscriptionReseau.Inscrit)
        assertEquals(2, srvBon.requetesInscrireRecues.size)
        assertTrue(srvBon.requetesInscrireRecues[0].contentEquals(srvBon.requetesInscrireRecues[1]))
    }
}
