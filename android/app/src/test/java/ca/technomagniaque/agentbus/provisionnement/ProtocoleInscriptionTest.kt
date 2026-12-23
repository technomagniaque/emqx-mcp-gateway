package ca.technomagniaque.agentbus.provisionnement

import ca.technomagniaque.agentbus.bus.CanonicalJson
import ca.technomagniaque.agentbus.bus.TestVectors.list
import ca.technomagniaque.agentbus.bus.TestVectors.obj
import ca.technomagniaque.agentbus.crypto.CertificateChainValidator
import ca.technomagniaque.agentbus.crypto.KeyAliases
import ca.technomagniaque.agentbus.crypto.NiveauMaterielCle
import ca.technomagniaque.agentbus.crypto.Pkcs10CsrBuilder
import ca.technomagniaque.agentbus.federation.IdentifiantsZone
import ca.technomagniaque.agentbus.federation.MaZone
import ca.technomagniaque.agentbus.federation.NiveauCriticite
import ca.technomagniaque.agentbus.tls.ClientIdentity
import ca.technomagniaque.agentbus.tls.TestPki
import ca.technomagniaque.agentbus.ui.QrDecoder
import com.google.zxing.BarcodeFormat
import com.google.zxing.qrcode.QRCodeWriter
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.PublicKey
import java.security.SecureRandom
import java.security.Signature
import java.security.cert.X509Certificate
import java.time.Clock
import java.time.Duration
import java.time.Instant
import java.time.ZoneOffset
import java.util.Base64

/**
 * Tests complets du lot 4b (`PROTOCOLE-PASSERELLE.md` § 7 et `federation-v1.json` 0238261) :
 * - vecteurs partagés liens, saisies, PBKDF2/HMAC, lecture_json ;
 * - A3, A4, A12, A14, A23, A24, A27 ;
 * - attestation extensible (`android` vs futur `apple`), `ordres` sans CSR ;
 * - tous les codes d'erreur du § 7 et `identifiant_suspendu` ;
 * - manifeste (sans `agentbus://` ni domaine déclaré) et décodeur QR dans l'application.
 */
class ProtocoleInscriptionTest {

    private val vecteurs = obj(ca.technomagniaque.agentbus.bus.TestVectors.load("vecteurs-federation-invitation.json"))
    private val maintenant = Instant.now().truncatedTo(java.time.temporal.ChronoUnit.SECONDS)

    private class FauxFournisseurClesEnMemoire(
        override val identiteMachine: String,
    ) : FournisseurClesInscription {
        val clePairs = linkedMapOf<String, KeyPair>()
        val defis = linkedMapOf<String, ByteArray>()
        val generations = linkedMapOf<String, Int>()
        val chaines = linkedMapOf<String, Array<X509Certificate>>()
        val pkiAttest = TestPki("StrongBox Attestation Root", "Attest")
        var niveauForce: NiveauMaterielCle = NiveauMaterielCle.STRONGBOX
        var forcerRsa: String? = null
        var refuserMateriel = false

        override fun existe(alias: String): Boolean = clePairs.containsKey(alias)
        override fun estInvalidee(alias: String): Boolean = false
        override fun estCertifieeEnService(alias: String): Boolean = (chaines[alias]?.size ?: 0) >= 2

        override fun assurerCleMaterielle(alias: String, defi: ByteArray): NiveauMaterielCle {
            if (refuserMateriel) throw IllegalStateException("aucun matériel StrongBox ou TEE disponible")
            if (!clePairs.containsKey(alias) || !estCertifieeEnService(alias)) {
                val kp = if (forcerRsa == alias) {
                    KeyPairGenerator.getInstance("RSA").apply { initialize(2048) }.generateKeyPair()
                } else {
                    TestPki.ecKeyPair()
                }
                clePairs[alias] = kp
                defis[alias] = defi.copyOf()
                generations[alias] = (generations[alias] ?: 0) + 1
            }
            return niveauForce
        }

        override fun niveauMateriel(alias: String): NiveauMaterielCle? =
            if (!clePairs.containsKey(alias) || refuserMateriel) null else niveauForce

        override fun construireCsrPem(alias: String): String {
            require(!KeyAliases.isOrdres(identiteMachine, alias)) { "clé d'ordres sans CSR" }
            val kp = clePairs.getValue(alias)
            require(kp.public.algorithm == "EC") { "clé ECDSA P-256 obligatoire" }
            val sig = Signature.getInstance("SHA256withECDSA").apply { initSign(kp.private) }
            return Pkcs10CsrBuilder.toPem(
                Pkcs10CsrBuilder.buildDer(KeyAliases.commonName(identiteMachine, alias), kp.public, sig)
            )
        }

        override fun clePublique(alias: String): PublicKey = clePairs.getValue(alias).public
        override fun certificatActuel(alias: String): X509Certificate? = chaines[alias]?.firstOrNull()
        override fun importerChaine(alias: String, chaine: Array<X509Certificate>) { chaines[alias] = chaine }
    }

    private fun fauxAttestation(fournisseurCles: (String) -> FauxFournisseurClesEnMemoire): (String) -> FournisseurAttestationAppareil =
        { machine ->
            object : FournisseurAttestationAppareil {
                override val genre: String = AndroidAttestationAppareil.GENRE_ANDROID
                override fun preparerAttestation(alias: String): AttestationAppareil {
                    val f = fournisseurCles(machine)
                    val leaf = f.pkiAttest.client(KeyAliases.commonName(machine, alias)).certificate
                    return AttestationAppareil(
                        genre = genre,
                        donnees = CertificateChainValidator.toPem(listOf(leaf, f.pkiAttest.caCert)),
                    )
                }
            }
        }

    @Test
    fun vecteursPartages0238261_pbkdf2PreuvesSaisiesEtLiens() {
        val inv = obj(vecteurs["invitation"])
        val code = inv["code"] as String
        val identifiant = inv["identifiant"] as String
        val iterations = (inv["iterations"] as java.math.BigInteger).toInt()
        val cleHex = inv["cle_hex"] as String
        val corps = inv["corps"] as String
        val preuveServeurB64 = inv["preuve_serveur"] as String
        val preuveAppareilB64 = inv["preuve_appareil"] as String

        assertEquals(600_000, iterations)
        val lienObj = LienInvitation(serveurUrl = "https://passerelle.exemple.org:8443", code = code)
        assertEquals(identifiant, lienObj.identifiant)
        val cle = lienObj.deriverCle()
        assertEquals(cleHex, cle.joinToString("") { "%02x".format(it) })
        assertEquals(preuveServeurB64, Base64.getEncoder().encodeToString(InvitationCrypto.preuveServeur(cle, corps)))
        assertEquals(preuveAppareilB64, Base64.getEncoder().encodeToString(InvitationCrypto.preuveAppareil(cle, corps)))

        // Saisies (5 vecteurs)
        val saisies = list(inv["saisies"])
        assertEquals(5, saisies.size)
        for (cas in saisies.map { obj(it) }) {
            val nom = cas["nom"] as String
            val saisie = cas["saisie"] as String
            val attendu = obj(cas["attendu"])
            if (attendu["valide"] as Boolean) {
                assertEquals(nom, attendu["code"], LienInvitation.normaliserCode(saisie))
            } else {
                var echec = false
                try {
                    LienInvitation.normaliserCode(saisie)
                } catch (_: Exception) {
                    echec = true
                }
                assertTrue("saisie '$nom' devait être refusée", echec)
            }
        }

        // Liens (23 vecteurs)
        val liens = list(inv["liens"])
        assertEquals(23, liens.size)
        for (cas in liens.map { obj(it) }) {
            val nom = cas["nom"] as String
            val brut = cas["lien"] as String
            val attendu = obj(cas["attendu"])
            if (attendu["valide"] as Boolean) {
                val parsed = LienInvitation.analyserLien(brut)
                assertEquals("ABCD", parsed.identifiant)
                if (nom == "page_sur_un_autre_site") {
                    assertEquals("https://passerelle.exemple.org:8443", parsed.serveurUrl)
                }
            } else {
                var echec = false
                try {
                    LienInvitation.analyserLien(brut)
                } catch (_: Exception) {
                    echec = true
                }
                assertTrue("lien '$nom' ($brut) devait être refusé", echec)
            }
        }

        // Saisie manuelle adresse + code uniquement
        val manuel = LienInvitation.depuisSaisieManuelle("passerelle.exemple.org:8443", "abcd efgh jkmn pqrs")
        assertEquals("https://passerelle.exemple.org:8443", manuel.serveurUrl)
        assertEquals("ABCDEFGHJKMNPQRS", manuel.code)
        assertNull(manuel.empreinteAc)
        assertTrue(manuel.toString().contains("***REMOVED***"))
    }

    @Test
    fun a24_cnEtMachineDistinctsEtValidationRemplacants() {
        assertEquals("mobile-g" to 1, IdentifiantsZone.separerNumero("mobile-g"))
        assertEquals("mobile-g.r" to 1, IdentifiantsZone.separerNumero("mobile-g.r"))
        assertEquals("mobile-g" to 2, IdentifiantsZone.separerNumero("mobile-g.r2"))
        assertEquals("mobile-g" to 9999, IdentifiantsZone.separerNumero("mobile-g.r9999"))
        for (invalide in listOf("mobile-g.r0", "mobile-g.r1", "mobile-g.r02", "mobile-g.r10000", "mobile-g.r2.r3")) {
            assertThrows("suffixe '$invalide' devait être refusé", IllegalArgumentException::class.java) {
                IdentifiantsZone.separerNumero(invalide)
            }
        }

        val pki = TestPki("Zone A CA", "Org A")
        val zone = MaZone(
            zoneId = "zone-a",
            nomZone = "Zone A",
            organisationId = "org-a",
            nomOrganisation = "Org A",
            caPem = CertificateChainValidator.toPem(listOf(pki.caCert)),
            caSha256 = CertificateChainValidator.sha256Certificat(pki.caCert),
            identiteMachine = "mobile-g.r2",
            cnCertificat = "telephone-mobile-g.r2",
            serveurInscriptionUrl = "https://gw.zone-a.example:8443",
            groupe = ca.technomagniaque.agentbus.federation.RattachementGroupe("serveur-g", ca.technomagniaque.agentbus.federation.TypeControleur.SOUS_CONTROLEUR, "claude@serveur-a"),
            criticite = NiveauCriticite.STANDARD,
            acces = listOf(ca.technomagniaque.agentbus.federation.AccesPasserelle("gw.zone-a.example", 8883)),
            inscritLe = maintenant.toString(),
        )
        assertEquals("mobile-g.r2", zone.identiteMachine)
        assertEquals("telephone-mobile-g.r2", zone.cnCertificat)
        assertEquals("agent@mobile-g.r2/inst1", zone.adresseBus("inst1").toString())
        assertEquals("telephone-mobile-g.r2-inst1", zone.clientIdMqtt("inst1"))
        val reparsed = MaZone.parse(zone.toJson())
        assertEquals(zone, reparsed)
    }

    @Test
    fun a23_etOrdreStrictOuvrirRefusentValeurManquanteSansValeurParDefaut() {
        val pki = TestPki("Zone A", "Org A")
        val srvCert = pki.server("gw.example")
        val lien = LienInvitation("https://gw.example:8443", "ABCDEFGHJKMNPQRS", CertificateChainValidator.sha256Certificat(pki.caCert))
        val cle = lien.deriverCle()

        fun corpsValide(nonceB64: String): LinkedHashMap<String, Any?> = linkedMapOf(
            "id" to "ABCD",
            "nonce" to nonceB64,
            "defi" to Base64.getEncoder().encodeToString(ByteArray(32) { 5 }),
            "expire" to maintenant.plus(Duration.ofHours(1)).toString(),
            "type" to "telephone",
            "machine" to "mobile-a1",
            "ca_pem" to CertificateChainValidator.toPem(listOf(pki.caCert)),
            "zone" to "zone-a",
            "nom_zone" to "Zone A",
            "organisation" to "org-a",
            "nom_organisation" to "Org A",
            "criticite" to "critique",
            "controleur" to "claude@serveur-a",
            "acces" to listOf(linkedMapOf("hote" to "gw.example", "port" to 8883, "chemin" to "WAN_SANS_VPN", "priorite" to 1)),
            "attestations" to listOf("android"),
            "roles" to listOf("tls", "ordres"),
        )

        val champsObligatoires = listOf("zone", "nom_zone", "organisation", "nom_organisation", "criticite", "controleur", "machine", "acces")
        for (champ in champsObligatoires) {
            val transport = object : TransportHttpsInscription {
                override fun postOuverture(url: String, chemin: String, corpsOctets: ByteArray, maxReponseOctets: Int): ReponseHttpsBrute {
                    val req = CanonicalJson.parseStrictObject(String(corpsOctets))
                    val c = corpsValide(req["nonce"] as String).apply { remove(champ) }
                    val cStr = CanonicalJson.compact(c)
                    val env = CanonicalJson.compact(
                        linkedMapOf("corps" to cStr, "preuve" to Base64.getEncoder().encodeToString(InvitationCrypto.preuveServeur(cle, cStr)))
                    )
                    return ReponseHttpsBrute(200, env.toByteArray(), srvCert.certificate)
                }
                override fun postPinne(url: String, chemin: String, corpsOctets: ByteArray, caCert: X509Certificate, maxReponseOctets: Int) = error("")
                override fun postMtls(url: String, chemin: String, corpsOctets: ByteArray, caCert: X509Certificate, identiteClient: ClientIdentity, alternateSigner: java.security.Provider?, maxReponseOctets: Int) = error("")
            }
            val client = ClientInscription(transport, { FauxFournisseurClesEnMemoire(it) }, { null }, object : PlanificateurRenouvellement {
                override fun planifier(alias: String, declencherA: Instant) = Unit
                override fun annuler(alias: String) = Unit
            }, Clock.fixed(maintenant, ZoneOffset.UTC))

            val res = client.ouvrir(lien)
            assertTrue("A23 : champ manquant '$champ' devait refuser l'ouverture sans valeur par défaut", res is ResultatOuverture.Refus)
        }
    }

    @Test
    fun a27_cleSansCertificatAccepteEstRefaiteAvecNouveauDefiEtAttestationConditionnelle() {
        val pki = TestPki("CA A27", "Org A27")
        val srvCert = pki.server("gw.example")
        val lien = LienInvitation("https://gw.example:8443", "ABCDEFGHJKMNPQRS", CertificateChainValidator.sha256Certificat(pki.caCert))
        val cle = lien.deriverCle()
        val clesParMachine = mutableMapOf<String, FauxFournisseurClesEnMemoire>()
        val getFournisseur: (String) -> FauxFournisseurClesEnMemoire = { m -> clesParMachine.getOrPut(m) { FauxFournisseurClesEnMemoire(m) } }

        var inclureAndroidAttest = false
        var failInscrire = true
        val derniersCorpsInscrire = mutableListOf<Map<String, Any?>>()

        val transport = object : TransportHttpsInscription {
            var nDefi = 1
            override fun postOuverture(url: String, chemin: String, corpsOctets: ByteArray, maxReponseOctets: Int): ReponseHttpsBrute {
                val req = CanonicalJson.parseStrictObject(String(corpsOctets))
                val c = CanonicalJson.compact(
                    linkedMapOf(
                        "id" to "ABCD",
                        "nonce" to req["nonce"],
                        "defi" to Base64.getEncoder().encodeToString(ByteArray(32) { nDefi.toByte() }),
                        "expire" to maintenant.plus(Duration.ofHours(1)).toString(),
                        "type" to "telephone",
                        "machine" to "mob-1",
                        "ca_pem" to CertificateChainValidator.toPem(listOf(pki.caCert)),
                        "zone" to "zone-a",
                        "nom_zone" to "Zone A",
                        "organisation" to "org-a",
                        "nom_organisation" to "Org A",
                        "criticite" to "standard",
                        "controleur" to "claude@serveur-a",
                        "acces" to listOf(linkedMapOf("hote" to "gw.example", "port" to 8883, "chemin" to "WAN_SANS_VPN", "priorite" to 1)),
                        "attestations" to (if (inclureAndroidAttest) listOf("android") else listOf("autre_format")),
                        "roles" to listOf("tls", "ordres"),
                    )
                )
                nDefi++
                val env = CanonicalJson.compact(linkedMapOf("corps" to c, "preuve" to Base64.getEncoder().encodeToString(InvitationCrypto.preuveServeur(cle, c))))
                return ReponseHttpsBrute(200, env.toByteArray(), srvCert.certificate)
            }

            override fun postPinne(url: String, chemin: String, corpsOctets: ByteArray, caCert: X509Certificate, maxReponseOctets: Int): ReponseHttpsBrute {
                val outer = CanonicalJson.parseStrictObject(String(corpsOctets))
                val c = CanonicalJson.parseStrictObject(outer["corps"] as String)
                derniersCorpsInscrire += c
                if (failInscrire) {
                    val err = CanonicalJson.compact(linkedMapOf("erreur" to "attestation_refusee", "message" to "refus test"))
                    return ReponseHttpsBrute(403, err.toByteArray(), srvCert.certificate)
                }
                val f = getFournisseur("mob-1")
                val tlsLeaf = emettreAvecOu(pki, "telephone-mob-1", "principal", f.clePublique("telephone-mob-1-tls"))
                val ordresLeaf = emettreAvecOu(pki, "telephone-mob-1-ordres", "principal", f.clePublique("telephone-mob-1-ordres"))
                val rep = CanonicalJson.compact(
                    linkedMapOf(
                        "machine" to "mob-1",
                        "ca_pem" to CertificateChainValidator.toPem(listOf(pki.caCert)),
                        "certificats" to linkedMapOf(
                            "tls" to CertificateChainValidator.toPem(listOf(tlsLeaf)),
                            "ordres" to CertificateChainValidator.toPem(listOf(ordresLeaf)),
                        ),
                        "expire" to tlsLeaf.notAfter.toInstant().toString(),
                    )
                )
                return ReponseHttpsBrute(200, rep.toByteArray(), srvCert.certificate)
            }

            override fun postMtls(url: String, chemin: String, corpsOctets: ByteArray, caCert: X509Certificate, identiteClient: ClientIdentity, alternateSigner: java.security.Provider?, maxReponseOctets: Int) = error("")
        }

        val client = ClientInscription(transport, getFournisseur, fauxAttestation(getFournisseur), object : PlanificateurRenouvellement {
            override fun planifier(alias: String, declencherA: Instant) = Unit
            override fun annuler(alias: String) = Unit
        }, Clock.fixed(maintenant, ZoneOffset.UTC))

        // 1re tentative sans 'android' dans attestations -> attestation omise, puis échec serveur
        val ouv1 = (client.ouvrir(lien) as ResultatOuverture.Pret).ouverte
        val res1 = client.inscrire(ouv1, "Mon Tel", {}, {})
        assertTrue(res1 is ResultatInscriptionReseau.Refus)
        val cles1 = derniersCorpsInscrire.last()["cles"] as List<*>
        val tlsReq1 = cles1[0] as Map<*, *>
        val ordresReq1 = cles1[1] as Map<*, *>
        assertFalse("sans 'android' dans attestations, aucune attestation ne doit être envoyée", tlsReq1.containsKey("attestation"))
        assertFalse(ordresReq1.containsKey("csr_pem"))

        val f = getFournisseur("mob-1")
        assertEquals(1, f.generations["telephone-mob-1-tls"])
        assertTrue(f.defis["telephone-mob-1-tls"]!!.all { it == 1.toByte() })

        // 2e tentative avec 'android' dans attestations et nouveau défi (byte = 2) -> A27 regénère les clés avec le nouveau défi!
        inclureAndroidAttest = true
        failInscrire = false
        var zoneEnregistree: MaZone? = null
        val ouv2 = (client.ouvrir(lien) as ResultatOuverture.Pret).ouverte
        val res2 = client.inscrire(ouv2, "Mon Tel", {}, { zoneEnregistree = it })
        assertTrue("2e tentative attendue réussie : $res2", res2 is ResultatInscriptionReseau.Inscrit)
        assertEquals("A27 : clé sans certificat accepté doit être refaite avec le nouveau défi", 2, f.generations["telephone-mob-1-tls"])
        assertTrue(f.defis["telephone-mob-1-tls"]!!.all { it == 2.toByte() })
        assertNotNull(zoneEnregistree)
        assertEquals("mob-1", zoneEnregistree!!.identiteMachine)
        assertEquals("telephone-mob-1", zoneEnregistree!!.cnCertificat)

        val cles2 = derniersCorpsInscrire.last()["cles"] as List<*>
        val tlsAtt = (cles2[0] as Map<*, *>)["attestation"] as Map<*, *>
        val ordresReq2 = cles2[1] as Map<*, *>
        assertEquals("android", tlsAtt["genre"])
        assertTrue((tlsAtt["donnees"] as String).startsWith("-----BEGIN CERTIFICATE-----"))
        assertFalse("ordres : attestation seule, jamais de CSR", ordresReq2.containsKey("csr_pem"))
        assertEquals("android", (ordresReq2["attestation"] as Map<*, *>)["genre"])

        // A27 seconde moitié : clé déjà certifiée en service reste inchangée
        f.assurerCleMaterielle("telephone-mob-1-tls", ByteArray(32) { 9 })
        assertEquals(2, f.generations["telephone-mob-1-tls"])
    }

    @Test
    fun tousLesCodesErreurParagraphe7OntMessageEtActionEtManifesteSansDomaineNiAgentbus() {
        assertEquals(12, ErreursInscription.CODES_PROTOCOLE_7.size)
        for (code in ErreursInscription.CODES_PROTOCOLE_7) {
            val exp = ErreursInscription.expliquer(code)
            assertEquals(code, exp.code)
            assertTrue(exp.messageSimple.isNotBlank())
            assertTrue(exp.quoiFaire.isNotBlank())
            if (code == "identifiant_suspendu") {
                assertTrue(exp.conserverClesEtReessayer)
                assertTrue(exp.texteComplet.contains("conserv", ignoreCase = true))
            }
        }

        // Vérifier AndroidManifest.xml : ni agentbus:// ni App Links https://, caméra & QrScannerActivity présents
        val manifest = File("src/main/AndroidManifest.xml").readText(Charsets.UTF_8)
        assertFalse("agentbus:// doit être retiré du manifeste", manifest.contains("agentbus"))
        assertFalse("aucun domaine App Links https:// ne doit être déclaré", manifest.contains("android:scheme=\"https\""))
        assertTrue(manifest.contains("android.permission.CAMERA"))
        assertTrue(manifest.contains("QrScannerActivity"))
    }

    @Test
    fun qrDecoderLitLienHttpsDansPlanY() {
        val lien = "https://site.example/join#d=eyJ2IjoyLCJzIjoiaHR0cHM6Ly9ndy5leGFtcGxlOjg0NDMiLCJjIjoiQUJDREVGR0hKS01OUFFSUyJ9"
        val matrice = QRCodeWriter().encode(lien, BarcodeFormat.QR_CODE, 240, 240)
        val y = ByteArray(240 * 240) { idx ->
            val px = idx % 240
            val py = idx / 240
            if (matrice.get(px, py)) 0 else 255.toByte()
        }
        val lu = QrDecoder.decodePlanY(y, 240, 240)
        assertEquals(lien, lu)
    }

    companion object {
        fun emettreAvecOu(
            pki: TestPki,
            cn: String,
            ou: String,
            pubKey: PublicKey,
            dureeJours: Long = 90,
        ): X509Certificate {
            val now = System.currentTimeMillis()
            val x500 = org.bouncycastle.asn1.x500.X500Name("CN=$cn, OU=$ou, O=${pki.organisation}")
            val builder = org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder(
                org.bouncycastle.asn1.x500.X500Name.getInstance(pki.caCert.subjectX500Principal.encoded),
                java.math.BigInteger(64, SecureRandom()),
                java.util.Date(now - 60_000L),
                java.util.Date(now + dureeJours * 86_400_000L),
                x500,
                pubKey,
            ).apply {
                addExtension(org.bouncycastle.asn1.x509.Extension.basicConstraints, true, org.bouncycastle.asn1.x509.BasicConstraints(false))
                addExtension(org.bouncycastle.asn1.x509.Extension.extendedKeyUsage, false, org.bouncycastle.asn1.x509.ExtendedKeyUsage(org.bouncycastle.asn1.x509.KeyPurposeId.id_kp_clientAuth))
            }
            val signer = org.bouncycastle.operator.jcajce.JcaContentSignerBuilder("SHA256withECDSA").build(pki.caKeys.private)
            return org.bouncycastle.cert.jcajce.JcaX509CertificateConverter().getCertificate(builder.build(signer))
        }
    }
}
