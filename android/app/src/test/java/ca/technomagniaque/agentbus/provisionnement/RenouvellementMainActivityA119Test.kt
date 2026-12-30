package ca.technomagniaque.agentbus.provisionnement

import androidx.work.testing.WorkManagerTestInitHelper
import ca.technomagniaque.agentbus.bus.CanonicalJson
import ca.technomagniaque.agentbus.crypto.CertificateChainValidator
import ca.technomagniaque.agentbus.crypto.KeyAliases
import ca.technomagniaque.agentbus.crypto.NiveauMaterielCle
import ca.technomagniaque.agentbus.federation.AccesPasserelle
import ca.technomagniaque.agentbus.federation.LectureStricteProtocole
import ca.technomagniaque.agentbus.federation.MaZone
import ca.technomagniaque.agentbus.federation.MaZoneStore
import ca.technomagniaque.agentbus.federation.MagasinRevocations
import ca.technomagniaque.agentbus.federation.NiveauCriticite
import ca.technomagniaque.agentbus.federation.RattachementGroupe
import ca.technomagniaque.agentbus.federation.TypeControleur
import ca.technomagniaque.agentbus.mqtt.BusService
import ca.technomagniaque.agentbus.tls.ClientIdentity
import ca.technomagniaque.agentbus.tls.TestPki
import ca.technomagniaque.agentbus.ui.MainActivity
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.asn1.x509.BasicConstraints
import org.bouncycastle.asn1.x509.ExtendedKeyUsage
import org.bouncycastle.asn1.x509.Extension
import org.bouncycastle.asn1.x509.KeyPurposeId
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.Robolectric
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.Shadows
import org.robolectric.annotation.Config
import java.io.File
import java.io.InputStream
import java.io.OutputStream
import java.math.BigInteger
import java.security.Key
import java.security.KeyPair
import java.security.KeyStoreSpi
import java.security.PrivateKey
import java.security.Provider
import java.security.PublicKey
import java.security.SecureRandom
import java.security.Security
import java.security.Signature
import java.security.cert.Certificate
import java.security.cert.X509Certificate
import java.time.Duration
import java.time.Instant
import java.time.temporal.ChronoUnit
import java.util.Base64
import java.util.Collections
import java.util.Date
import java.util.Enumeration
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger

/**
 * A119 : à l'ouverture de `MainActivity`, le renouvellement silencieux doit tenir compte des
 * listes de révocations signées persistées sur disque ; si l'autorité d'appareils est révoquée
 * par liste signée, aucun appel réseau de renouvellement ne doit partir.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35])
class RenouvellementMainActivityA119Test {

    private var fakeProvider: Provider? = null

    companion object {
        private val cles = mutableMapOf<String, PrivateKey>()
        private val chaines = mutableMapOf<String, Array<Certificate>>()
    }

    class FakeAndroidKeyStoreSpi : KeyStoreSpi() {
        override fun engineGetKey(alias: String, password: CharArray?): Key? = cles[alias]
        override fun engineGetCertificateChain(alias: String): Array<Certificate>? = chaines[alias]
        override fun engineGetCertificate(alias: String): Certificate? = chaines[alias]?.firstOrNull()
        override fun engineGetCreationDate(alias: String): Date = Date(0)
        override fun engineSetKeyEntry(alias: String, key: Key, password: CharArray?, chain: Array<Certificate>?) {
            if (key is PrivateKey) cles[alias] = key
            if (chain != null) chaines[alias] = chain
        }
        override fun engineSetKeyEntry(alias: String, key: ByteArray?, chain: Array<Certificate>?) = Unit
        override fun engineSetCertificateEntry(alias: String, cert: Certificate) {
            chaines[alias] = arrayOf(cert)
        }
        override fun engineDeleteEntry(alias: String) {
            cles.remove(alias); chaines.remove(alias)
        }
        override fun engineAliases(): Enumeration<String> = Collections.enumeration((cles.keys + chaines.keys).toSet())
        override fun engineContainsAlias(alias: String): Boolean = alias in cles || alias in chaines
        override fun engineSize(): Int = (cles.keys + chaines.keys).toSet().size
        override fun engineIsKeyEntry(alias: String): Boolean = alias in cles
        override fun engineIsCertificateEntry(alias: String): Boolean = alias in chaines && alias !in cles
        override fun engineGetCertificateAlias(cert: Certificate): String? = null
        override fun engineStore(stream: OutputStream?, password: CharArray?) = Unit
        override fun engineLoad(stream: InputStream?, password: CharArray?) = Unit
    }

    @Before
    fun init() {
        WorkManagerTestInitHelper.initializeTestWorkManager(RuntimeEnvironment.getApplication())
        BusService.preparerSessionPourTest(null)
        cles.clear()
        chaines.clear()
        val p = object : Provider("AndroidKeyStore", 1.0, "Fake AndroidKeyStore for Robolectric") {
            init {
                put("KeyStore.AndroidKeyStore", FakeAndroidKeyStoreSpi::class.java.name)
            }
        }
        fakeProvider = p
        Security.insertProviderAt(p, 1)
    }

    @After
    fun tearDown() {
        val ctx = RuntimeEnvironment.getApplication()
        BusService.preparerSessionPourTest(null)
        File(ctx.filesDir, "agentbus-revocations.json").delete()
        File(ctx.filesDir, "agentbus-revocations.json.alerte").delete()
        runCatching { MaZoneStore(ctx).quitterZone(true, {}) }
        fakeProvider?.let { Security.removeProvider(it.name) }
        cles.clear()
        chaines.clear()
    }

    private fun issueCert(
        pki: TestPki,
        cn: String,
        ou: String? = null,
        pub: PublicKey? = null,
        debut: Instant,
        fin: Instant,
    ): Pair<X509Certificate, KeyPair> {
        val kp = TestPki.ecKeyPair()
        val subject = if (ou != null) {
            X500Name("CN=$cn, OU=$ou, O=${pki.organisation}")
        } else {
            X500Name("CN=$cn, O=${pki.organisation}")
        }
        val builder = JcaX509v3CertificateBuilder(
            X500Name.getInstance(pki.caCert.subjectX500Principal.encoded),
            BigInteger(64, SecureRandom()),
            Date.from(debut),
            Date.from(fin),
            subject,
            pub ?: kp.public,
        )
        builder.addExtension(Extension.basicConstraints, true, BasicConstraints(false))
        builder.addExtension(Extension.extendedKeyUsage, false, ExtendedKeyUsage(KeyPurposeId.id_kp_clientAuth))
        val signer = JcaContentSignerBuilder("SHA256withECDSA").build(pki.caKeys.private)
        return JcaX509CertificateConverter().getCertificate(builder.build(signer)) to kp
    }

    private fun signerRevocation(corpsObj: Map<String, Any?>, cert: X509Certificate, cle: PrivateKey): String {
        val corps = CanonicalJson.compact(corpsObj)
        val sig = Signature.getInstance("SHA256withECDSA").apply {
            initSign(cle)
            update(("agentbus-revocations-v1\n$corps").toByteArray(Charsets.UTF_8))
        }.sign()
        return CanonicalJson.compact(
            mapOf(
                "corps" to corps,
                "cert_pem" to CertificateChainValidator.toPem(listOf(cert)),
                "sig" to Base64.getEncoder().encodeToString(sig),
            ),
        )
    }

    @Test
    fun mainActivity_autoriteRevoqueeParListeSignee_aucunRenouvellementDemande() {
        val ctx = RuntimeEnvironment.getApplication()
        val now = Instant.now().truncatedTo(ChronoUnit.SECONDS)
        val caHl = TestPki("CA HL", "organisation-a")
        val caApp = TestPki("CA App", "organisation-a")
        val admin = issueCert(caHl, "admin-organisation-a", debut = now.minusSeconds(600), fin = now.plusSeconds(86_400))

        val machine = "mob-a119"
        val zone = MaZone(
            zoneId = "zone-a",
            nomZone = "Zone A",
            organisationId = "organisation-a",
            nomOrganisation = "Org A",
            caPem = CertificateChainValidator.toPem(listOf(caApp.caCert)),
            caSha256 = CertificateChainValidator.sha256Certificat(caApp.caCert),
            identiteMachine = machine,
            serveurInscriptionUrl = "https://join.exemple.org:8443",
            groupe = RattachementGroupe("principal", TypeControleur.PRINCIPAL, "claude@serveur-a"),
            criticite = NiveauCriticite.STANDARD,
            acces = listOf(AccesPasserelle("127.0.0.1", 8883)),
            inscritLe = now.toString(),
            confianceJson = TestPki.confianceJsonPourTest("organisation-a", "zone-a", "claude@serveur-a", "standard", caApp.caCert, caHl.caCert),
        )
        MaZoneStore(ctx).enregistrerNouvelleZone(zone)

        val kpTls = TestPki.ecKeyPair()
        val kpOrdres = TestPki.ecKeyPair()
        val aliasTls = KeyAliases.tlsAlias(machine)
        val aliasOrdres = KeyAliases.ordresAlias(machine, 1)
        val cTls = issueCert(caApp, KeyAliases.cnTls(machine), "principal", kpTls.public, now.minus(Duration.ofDays(80)), now.plus(Duration.ofDays(10))).first
        val cOrdres = issueCert(caApp, KeyAliases.cnOrdres(machine), "principal", kpOrdres.public, now.minus(Duration.ofDays(80)), now.plus(Duration.ofDays(10))).first

        cles[aliasTls] = kpTls.private
        chaines[aliasTls] = arrayOf(cTls, caApp.caCert)
        cles[aliasOrdres] = kpOrdres.private
        chaines[aliasOrdres] = arrayOf(cOrdres, caApp.caCert)

        // Révoque l'unique autorité d'appareils via une liste signée stockée sur disque.
        val revFile = File(ctx.filesDir, "agentbus-revocations.json")
        val magasin = MagasinRevocations(revFile)
        val revCaApp = signerRevocation(
            corpsObj = linkedMapOf(
                "v" to 1,
                "organisation" to "organisation-a",
                "mandat" to 1,
                "version" to 12,
                "emis" to LectureStricteProtocole.ecrireDateUtc(now),
                "revoques" to listOf(CertificateChainValidator.sha256Certificat(caApp.caCert)),
                "groupes" to emptyList<String>(),
                "pour_zone" to null,
                "documents_gardes" to emptyList<String>(),
            ),
            cert = admin.first,
            cle = admin.second.private,
        )
        magasin.recevoir(revCaApp, zone.confianceLocale(), now)

        val appelsReseau = AtomicInteger(0)
        val verificationTerminee = CountDownLatch(1)
        val fournisseur = object : FournisseurClesInscription {
            override val identiteMachine = machine
            override fun existe(alias: String) = alias in cles
            override fun estInvalidee(alias: String) = false
            override fun estCertifieeEnService(alias: String) = alias in chaines
            override fun assurerCleMaterielle(alias: String, defi: ByteArray) = NiveauMaterielCle.STRONGBOX
            override fun niveauMateriel(alias: String) = NiveauMaterielCle.STRONGBOX
            override fun construireCsrPem(alias: String) = ""
            override fun clePublique(alias: String) = (chaines.getValue(alias).first() as X509Certificate).publicKey
            override fun importerChaine(alias: String, chaine: Array<X509Certificate>) { chaines[alias] = chaine.map { it as Certificate }.toTypedArray() }
            override fun certificatActuel(alias: String) = chaines[alias]?.firstOrNull() as? X509Certificate
        }
        val transport = object : TransportHttpsInscription {
            override fun postOuverture(url: String, chemin: String, corpsOctets: ByteArray, maxReponseOctets: Int) = error("inutile")
            override fun postPinne(url: String, chemin: String, corpsOctets: ByteArray, caCert: X509Certificate, maxReponseOctets: Int) = error("inutile")
            override fun postMtls(
                url: String, chemin: String, corpsOctets: ByteArray, caCert: X509Certificate,
                identiteClient: ClientIdentity, alternateSigner: Provider?, maxReponseOctets: Int,
            ): ReponseHttpsBrute {
                appelsReseau.incrementAndGet()
                verificationTerminee.countDown()
                return ReponseHttpsBrute(500, "{}".toByteArray(), caApp.caCert)
            }
        }
        val client = ClientInscription(
            transport = transport,
            fournisseurClesParMachine = { fournisseur },
            fournisseurAttestationParMachine = { null },
            planificateur = object : PlanificateurRenouvellement {
                override fun planifier(alias: String, declencherA: Instant) { verificationTerminee.countDown() }
                override fun annuler(alias: String) {}
            },
        )

        val controller = Robolectric.buildActivity(MainActivity::class.java)
        val activity = controller.get()
        // Injecte le client d'essai avant onCreate() pour observer si verifierRenouvellementSilencieux appelle le réseau.
        val champDelegate = MainActivity::class.java.getDeclaredField("clientInscription\$delegate").apply { isAccessible = true }
        champDelegate.set(activity, lazyOf(client))

        try {
            controller.create().start().resume()
            val fin = System.currentTimeMillis() + 3_000L
            while (System.currentTimeMillis() < fin && verificationTerminee.count > 0) {
                Shadows.shadowOf(android.os.Looper.getMainLooper()).idle()
                Thread.sleep(25L)
            }
            // Laisse encore un court instant au cas où une coroutine partirait après l'échec initial.
            Thread.sleep(150L)
            Shadows.shadowOf(android.os.Looper.getMainLooper()).idle()
            assertEquals(
                "A119 : avec l'AC d'appareils révoquée par liste signée, MainActivity ne doit envoyer aucun renouvellement",
                0,
                appelsReseau.get(),
            )
            // Vérifie aussi que le paramètre confianceActive est obligatoire (aucun pont $default généré).
            assertTrue(
                "A119 : renouvelerSiNecessaire ne doit avoir aucune valeur par défaut pour confianceActive",
                ClientInscription::class.java.declaredMethods.none { it.name == "renouvelerSiNecessaire\$default" },
            )
        } finally {
            controller.destroy()
        }
    }
}
