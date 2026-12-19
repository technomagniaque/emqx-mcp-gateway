package ca.technomagniaque.agentbus.appareil

import android.app.ActivityManager
import android.content.Context
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.security.keystore.KeyPermanentlyInvalidatedException
import android.security.keystore.KeyProperties
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import ca.technomagniaque.agentbus.R
import ca.technomagniaque.agentbus.bus.Address
import ca.technomagniaque.agentbus.bus.Addressing
import ca.technomagniaque.agentbus.bus.BusProtocol
import ca.technomagniaque.agentbus.bus.CanonicalJson
import ca.technomagniaque.agentbus.crypto.CertificateImporter
import ca.technomagniaque.agentbus.crypto.KeyAliases
import ca.technomagniaque.agentbus.crypto.KeystoreManager
import ca.technomagniaque.agentbus.crypto.SecretStore
import ca.technomagniaque.agentbus.mqtt.EndpointSelector
import ca.technomagniaque.agentbus.mqtt.InternetAvailability
import ca.technomagniaque.agentbus.mqtt.BusService
import ca.technomagniaque.agentbus.mqtt.MqttClients
import ca.technomagniaque.agentbus.mqtt.NetworkEndpoints
import ca.technomagniaque.agentbus.tls.PostQuantumTls
import ca.technomagniaque.agentbus.tls.TlsHandshakeInfo
import com.hivemq.client.mqtt.MqttGlobalPublishFilter
import com.hivemq.client.mqtt.datatypes.MqttQos
import com.hivemq.client.mqtt.mqtt5.Mqtt5AsyncClient
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeTrue
import org.junit.Test
import org.junit.runner.RunWith
import java.security.MessageDigest
import java.security.PrivateKey
import java.security.SecureRandom
import java.security.Signature
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.util.Date
import java.util.concurrent.CompletableFuture
import java.util.concurrent.TimeUnit
import javax.net.ssl.HttpsURLConnection

/**
 * Vérifications sur le **vrai** Pixel, lancées par `pixel-reinstaller.sh` (argument `verifier`) :
 *
 * - `cles` : les deux clés sont dans StrongBox, certifiées par homelab-ca (≥ 30 jours restants), avec les
 *   bonnes règles d'usage ; la clé TLS signe en `NONEwithECDSA` ; la clé d'ordres n'est pas invalidée.
 * - `motdepasse` : le mot de passe EMQX est présent et se déchiffre.
 * - `lan` : connexion à `192.168.0.20:8885` (TLS vérifié par homelab-ca) et aller-retour d'un message.
 * - `internet` : connexion **par le réseau cellulaire** (le Wi-Fi reste allumé ; seul ce processus est lié
 *   au réseau mobile) à `…:8883` en mTLS, groupe `X25519MLKEM768` exigé, aller-retour d'un message.
 *
 * Avant les tests réseau, le service de l'app est démarré ([premierPlan]) : le processus passe en service de
 * premier plan, comme en usage réel. Sans cela, une instrumentation tourne « en arrière-plan » et Android lui
 * coupe le réseau mesuré si les données en arrière-plan de l'app sont restreintes (constaté le 2026-12-13 :
 * `REJECT_METERED_BACKGROUND`, `effective=METERED_USER_RESTRICTED`).
 *
 * Les connexions de test ont leur propre identifiant MQTT et leur propre instance (`verif…`) : elles ne
 * publient aucune présence et ne gênent pas le service de l'app.
 */
@RunWith(AndroidJUnit4::class)
class VerificationsAppareil {

    private val context: Context get() = InstrumentationRegistry.getInstrumentation().targetContext

    private fun demande(nom: String): Boolean {
        val liste = Rapport.argument("verifier") ?: return false
        return liste == "tout" || nom in liste.split(',')
    }

    private fun ca(): X509Certificate = context.resources.openRawResource(R.raw.homelab_ca).use {
        CertificateFactory.getInstance("X.509").generateCertificate(it) as X509Certificate
    }

    @Test
    fun cles() {
        assumeTrue(demande("cles"))
        val km = KeystoreManager()
        val importer = CertificateImporter(context.resources.openRawResource(R.raw.homelab_ca))
        val limite = Date(System.currentTimeMillis() + 30L * 86_400_000)
        val ordresAlias = km.ordresAlias()
        for (alias in listOf(KeyAliases.TLS, ordresAlias)) {
            assertTrue("$alias absente", km.exists(alias))
            val info = km.keyInfo(alias)
            assertEquals("$alias hors StrongBox", KeyProperties.SECURITY_LEVEL_STRONGBOX, info.securityLevel)
            assertTrue("$alias non certifiée par homelab-ca", importer.isImported(alias))
            val leaf = importer.leafCertificate(alias)!!
            assertTrue("$alias : certificat expiré ou à moins de 30 jours (${leaf.notAfter})", leaf.notAfter.after(limite))
            Rapport.ligne("OK  $alias : StrongBox, certificat valable jusqu'au ${leaf.notAfter}")
        }
        val tls = km.keyInfo(KeyAliases.TLS)
        assertFalse("clé TLS : authentification exigée (le service ne pourrait pas signer)", tls.isUserAuthenticationRequired)
        val ordres = km.keyInfo(ordresAlias)
        assertTrue("clé d'ordres sans authentification", ordres.isUserAuthenticationRequired)
        assertEquals("clé d'ordres : biométrie forte seule attendue",
            KeyProperties.AUTH_BIOMETRIC_STRONG, ordres.userAuthenticationType)
        assertTrue("clé d'ordres : délai d'authentification non nul",
            ordres.userAuthenticationValidityDurationSeconds <= 0)
        Rapport.ligne("OK  clé d'ordres : biométrie forte exigée à chaque signature")

        // Clé TLS : signature NONEwithECDSA réelle (celle du CertificateVerify de TLS 1.3), vérifiée.
        val digest = MessageDigest.getInstance("SHA-256").digest("verification agentbus".toByteArray())
        val ks = java.security.KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        val sig = Signature.getInstance("NONEwithECDSA").apply {
            initSign(ks.getKey(KeyAliases.TLS, null) as PrivateKey); update(digest)
        }.sign()
        val ok = Signature.getInstance("NONEwithECDSA").apply {
            initVerify(km.publicKey(KeyAliases.TLS)); update(digest)
        }.verify(sig)
        assertTrue("clé TLS : signature NONEwithECDSA invalide", ok)
        Rapport.ligne("OK  clé TLS : signature NONEwithECDSA (StrongBox) vérifiée")

        // Clé d'ordres : une nouvelle empreinte enregistrée l'invalide pour toujours ; initSign le révèle
        // sans biométrie (la signature elle-même n'a pas lieu).
        try {
            Signature.getInstance("SHA256withECDSA").initSign(ks.getKey(ordresAlias, null) as PrivateKey)
            Rapport.ligne("OK  clé d'ordres $ordresAlias : utilisable (non invalidée)")
        } catch (e: KeyPermanentlyInvalidatedException) {
            throw AssertionError("clé d'ordres $ordresAlias INVALIDÉE (empreinte ou visage ajouté depuis sa création) : " +
                "relancer pixel-reinstaller.sh, qui crée et certifie la génération suivante", e)
        }
    }

    @Test
    fun motdepasse() {
        assumeTrue(demande("motdepasse"))
        val pw = SecretStore(context).emqxPassword()
        assertNotNull("mot de passe EMQX absent", pw)
        val longueur = pw!!.size
        pw.fill('\u0000')
        assertTrue("mot de passe EMQX vide", longueur > 0)
        Rapport.ligne("OK  mot de passe EMQX présent, déchiffré par le Keystore ($longueur caractères)")
    }

    @Test
    fun lan() {
        assumeTrue(demande("lan"))
        premierPlan()
        val ep = EndpointSelector.LAN
        val client = MqttClients.lan(ep, clientId(), ca(), HttpsURLConnection.getDefaultHostnameVerifier())
        val ms = allerRetour(client, BusProtocol.ACCOUNT_ANONYMOUS)
        Rapport.ligne("OK  LAN ${ep.host}:${ep.port} : TLS vérifié par homelab-ca, aller-retour MQTT en $ms ms")
    }

    @Test
    fun internet() {
        assumeTrue(demande("internet"))
        premierPlan()
        val cm = context.getSystemService(ConnectivityManager::class.java)
        val (mobile, rappel) = reseauCellulaire(cm)
        assertTrue("liaison au réseau cellulaire refusée", cm.bindProcessToNetwork(mobile))
        try {
            val access = when (val a = NetworkEndpoints(context).internet()) {
                is InternetAvailability.Ready -> a.access
                is InternetAvailability.Unavailable -> throw AssertionError("accès 8883 indisponible : ${a.reason}")
            }
            val ep = EndpointSelector.INTERNET
            etapesReseau(cm, mobile, ep.host, ep.port)
            val poignee = CompletableFuture<TlsHandshakeInfo>()
            val rejet = CompletableFuture<String>()
            val client = MqttClients.internet(ep, clientId(), ca(), access,
                onHandshake = { poignee.complete(it) }, onRejected = { rejet.complete(it) })
            val ms = try {
                allerRetour(client, KeyAliases.BUS_ACCOUNT)
            } catch (e: Throwable) {
                throw AssertionError("8883 : ${rejet.getNow(null)?.let { "TLS refusé : $it ; " } ?: ""}${e.message}", e)
            } finally {
                access.password?.fill(0)
            }
            val info = poignee.get(1, TimeUnit.SECONDS)
            assertEquals("groupe TLS négocié", PostQuantumTls.GROUP, info.group)
            assertEquals("TLSv1.3", info.protocol)
            Rapport.ligne("OK  Internet ${ep.host}:${ep.port} par le réseau mobile : mTLS (clé StrongBox), " +
                "${info.protocol}, groupe ${info.group}, aller-retour MQTT en $ms ms")
        } finally {
            cm.bindProcessToNetwork(null)
            cm.unregisterNetworkCallback(rappel)
        }
    }

    // --- outils ---------------------------------------------------------------------------------

    /**
     * Relevé pas à pas sur [reseau] avant MQTT, pour qu'un échec dise où il se produit : état du processus,
     * restriction des données en arrière-plan, résolution DNS, connexion TCP (5 s).
     */
    private fun etapesReseau(cm: ConnectivityManager, reseau: Network, hote: String, port: Int) {
        val info = ActivityManager.RunningAppProcessInfo().also { ActivityManager.getMyMemoryState(it) }
        val caps = cm.getNetworkCapabilities(reseau)
        Rapport.ligne("    processus : importance ${info.importance} ; réseau mesuré : " +
            "${caps?.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_METERED) == false} ; " +
            "restriction d'arrière-plan : ${cm.restrictBackgroundStatus}")
        var t = System.nanoTime()
        val adresses = try {
            reseau.getAllByName(hote)
        } catch (e: Exception) {
            throw AssertionError("DNS de $hote sur le réseau mobile : ${e.javaClass.simpleName}: ${e.message}", e)
        }
        Rapport.ligne("    DNS : ${adresses.joinToString { it.hostAddress ?: "?" }} " +
            "(${TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - t)} ms)")
        t = System.nanoTime()
        try {
            reseau.socketFactory.createSocket().use { it.connect(java.net.InetSocketAddress(adresses[0], port), 5_000) }
        } catch (e: Exception) {
            throw AssertionError("TCP ${adresses[0].hostAddress}:$port sur le réseau mobile : ${e.javaClass.simpleName}: ${e.message}", e)
        }
        Rapport.ligne("    TCP ${adresses[0].hostAddress}:$port : ouvert (${TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - t)} ms)")
    }

    /** Démarre le service de l'app et attend que ce processus soit un service de premier plan (≤ 15 s). */
    private fun premierPlan() {
        BusService.start(context)
        val info = ActivityManager.RunningAppProcessInfo()
        val fin = System.currentTimeMillis() + 15_000
        while (System.currentTimeMillis() < fin) {
            ActivityManager.getMyMemoryState(info)
            if (info.importance <= ActivityManager.RunningAppProcessInfo.IMPORTANCE_FOREGROUND_SERVICE) {
                Thread.sleep(1_000)   // mise à jour des règles réseau (netpolicy) après le changement d'état
                return
            }
            Thread.sleep(200)
        }
        throw AssertionError("le service de l'app n'est pas passé au premier plan (importance ${info.importance})")
    }

    private fun instance(): String {
        val b = ByteArray(3).also { SecureRandom().nextBytes(it) }
        return "verif" + b.joinToString("") { "%02x".format(it) }
    }

    private var adresse: Address? = null

    private fun clientId(): String {
        val a = Address(BusProtocol.KIND, BusProtocol.HOST, instance())
        adresse = a
        return "agent-${a.host}-${a.instance}"
    }

    /**
     * Connexion (session propre, sans présence), abonnement à sa boîte, message à soi-même ; durée en ms.
     * Le message est lu directement (champ `text`) : `BusProtocol.parseIncoming` ignore volontairement les
     * messages dont l'émetteur est l'instance elle-même. Chaque étape a son propre délai et son propre message.
     */
    private fun allerRetour(client: Mqtt5AsyncClient, compte: String): Long {
        val me = adresse!!
        val recu = CompletableFuture<Long>()
        val texte = "vérification adb ${System.currentTimeMillis()}"
        val boite = Addressing.inboxTopics(Addressing.DEFAULT_PREFIX, me)[0]
        client.publishes(MqttGlobalPublishFilter.ALL) { p ->
            if (!Addressing.topicMatches(boite, p.topic.toString())) return@publishes
            val m = try {
                CanonicalJson.parse(p.payloadAsBytes.toString(Charsets.UTF_8)) as? Map<*, *>
            } catch (_: IllegalArgumentException) {
                null
            }
            if (m?.get("text") == texte) recu.complete(System.nanoTime())
        }
        fun <T> etape(nom: String, secondes: Long, f: () -> java.util.concurrent.CompletableFuture<T>): T = try {
            f().get(secondes, TimeUnit.SECONDS)
        } catch (e: java.util.concurrent.TimeoutException) {
            throw AssertionError("$nom : pas de réponse en $secondes s", e)
        } catch (e: java.util.concurrent.ExecutionException) {
            val cause = generateSequence<Throwable>(e) { it.cause }.last()
            throw AssertionError("$nom : ${cause.javaClass.simpleName}: ${cause.message}", e)
        }
        val debut = System.nanoTime()
        try {
            etape("connexion MQTT", 25) {
                client.connectWith().cleanStart(true).sessionExpiryInterval(0).keepAlive(30).send()
            }
            etape("abonnement à $boite", 10) {
                client.subscribeWith().topicFilter(boite).qos(MqttQos.AT_LEAST_ONCE).send()
            }
            val (cible, charge) = BusProtocol.buildMessage(me, me.toString(), texte)
            etape("publication", 10) {
                client.publishWith()
                    .topic(Addressing.messageTopic(Addressing.DEFAULT_PREFIX, cible, compte))
                    .payload(CanonicalJson.compact(charge).toByteArray(Charsets.UTF_8))
                    .qos(MqttQos.AT_LEAST_ONCE).messageExpiryInterval(60)
                    .send()
            }
            val fin = etape("réception du message renvoyé par le broker", 15) { recu }
            return TimeUnit.NANOSECONDS.toMillis(fin - debut)
        } finally {
            try { client.disconnect().get(5, TimeUnit.SECONDS) } catch (_: Exception) { }
        }
    }

    /** Demande le réseau mobile (sans toucher au Wi-Fi) ; à rendre par `unregisterNetworkCallback`. */
    private fun reseauCellulaire(cm: ConnectivityManager): Pair<Network, ConnectivityManager.NetworkCallback> {
        val trouve = CompletableFuture<Network>()
        val cb = object : ConnectivityManager.NetworkCallback() {
            override fun onAvailable(network: Network) { trouve.complete(network) }
        }
        cm.requestNetwork(
            NetworkRequest.Builder()
                .addTransportType(NetworkCapabilities.TRANSPORT_CELLULAR)
                .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
                .build(), cb)
        return try {
            trouve.get(30, TimeUnit.SECONDS) to cb
        } catch (e: Exception) {
            cm.unregisterNetworkCallback(cb)
            throw AssertionError("aucun réseau cellulaire en 30 s (données mobiles coupées ?)", e)
        }
    }
}
