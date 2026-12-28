package ca.technomagniaque.agentbus.provisionnement

import ca.technomagniaque.agentbus.bus.CanonicalJson
import ca.technomagniaque.agentbus.bus.TestVectors
import ca.technomagniaque.agentbus.bus.TestVectors.list
import ca.technomagniaque.agentbus.bus.TestVectors.obj
import ca.technomagniaque.agentbus.crypto.CertificateChainValidator
import ca.technomagniaque.agentbus.crypto.NiveauMaterielCle
import ca.technomagniaque.agentbus.federation.ConfianceAppareil
import ca.technomagniaque.agentbus.federation.ConfianceLocale
import ca.technomagniaque.agentbus.federation.ErreurFederationProtocole
import ca.technomagniaque.agentbus.tls.ClientIdentity
import ca.technomagniaque.agentbus.tls.TestPki
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import java.security.Provider
import java.security.PublicKey
import java.security.SecureRandom
import java.security.cert.X509Certificate
import java.time.Clock
import java.time.Duration
import java.time.Instant
import java.time.ZoneOffset
import java.util.Base64

/**
 * Vérification des vecteurs partagés `confiance_appareil` (30 réponses + 5 cas `certificats`,
 * sceau v2 avec `controleur_groupe`) et `serveurs_mqtt` (8 cas) repris de `federation-v1.json` (`cd5d63b`).
 */
class ConfianceAppareilVecteursTest {

    private val docConfiance = obj(TestVectors.load("vecteurs-confiance-appareil.json"))
    private val docServeurs = obj(TestVectors.load("vecteurs-serveurs-mqtt.json"))
    private val docInvitation = obj(TestVectors.load("vecteurs-federation-invitation.json"))

    private val maintenant = Instant.parse(docConfiance["maintenant"] as String)
    private val clock = Clock.fixed(maintenant, ZoneOffset.UTC)
    private val codeInvitation = obj(docInvitation["invitation"])["code"] as String
    private val cle = InvitationCrypto.deriverCle(codeInvitation)
    private val cleTemoin = InvitationCrypto.deriverCleTemoin(codeInvitation)

    @Test
    fun vecteursConfianceAppareilEtServeursMqttSontPresents() {
        val ca = obj(docConfiance["confiance_appareil"])
        assertEquals(30, list(ca["reponses"]).size)
        assertEquals(5, list(ca["certificats"]).size)
        assertEquals(8, list(docServeurs["serveurs_mqtt"]).size)
    }

    @Test
    fun verifierOuvertureRespecteLes30VecteursEtLes5Certificats() {
        val ca = obj(docConfiance["confiance_appareil"])
        val sceauAttendu = ca["sceau"] as String
        val org = ca["organisation"] as String
        val chef = ca["controleur_groupe"] as? String
        val confTexte = ca["confiance"] as String
        val sceauReel = Base64.getEncoder().encodeToString(InvitationCrypto.sceauConfiance(cleTemoin, org, chef, confTexte))
        assertEquals("sceau_confiance v2 exact", sceauAttendu, sceauReel)

        val reponses = list(ca["reponses"]).map { obj(it) }
        assertEquals(30, reponses.size)
        for (cas in reponses) {
            val nom = cas["nom"] as String
            val corpsBrut = cas["corps"] as String
            val attendu = obj(cas["attendu"])
            val valide = attendu["valide"] as Boolean
            if (valide) {
                val verif = ConfianceAppareil.verifierOuverture(corpsBrut, cleTemoin)
                assertTrue("cas '$nom' texte non vide", verif.confianceJson.isNotBlank())
                assertTrue("cas '$nom' zone présente", verif.confiance.zones.size == 1)
            } else {
                val codeAttendu = attendu["code"] as String
                try {
                    ConfianceAppareil.verifierOuverture(corpsBrut, cleTemoin)
                    fail("cas '$nom' devait être refusé avec '$codeAttendu'")
                } catch (e: ErreurFederationProtocole) {
                    assertEquals("cas '$nom' : code attendu '$codeAttendu', reçu '${e.code}' (${e.message})", codeAttendu, e.code)
                }
            }
        }

        val confianceBase = ConfianceLocale.depuisJson(confTexte)
        val certificats = list(ca["certificats"]).map { obj(it) }
        assertEquals(5, certificats.size)
        for (cas in certificats) {
            val nom = cas["nom"] as String
            val orgCas = cas["organisation"] as String
            val chefCas = cas["controleur_groupe"] as? String
            val pem = cas["cert_pem"] as String
            val attendu = obj(cas["attendu"])
            val valide = attendu["valide"] as Boolean
            if (valide) {
                val cert = ConfianceAppareil.verifierCertificat(pem, confianceBase, orgCas, chefCas, maintenant)
                assertEquals("cas cert '$nom'", orgCas, cert.organisation)
            } else {
                val codeAttendu = attendu["code"] as String
                try {
                    ConfianceAppareil.verifierCertificat(pem, confianceBase, orgCas, chefCas, maintenant)
                    fail("cas cert '$nom' devait être refusé avec '$codeAttendu'")
                } catch (e: ErreurFederationProtocole) {
                    assertEquals("cas cert '$nom'", codeAttendu, e.code)
                }
            }
        }
    }

    @Test
    fun ouvrirVerifieConfianceScelleeSansCreerDeCleSurRefus() {
        val nowTest = Instant.now().truncatedTo(java.time.temporal.ChronoUnit.SECONDS)
        val clockTest = Clock.fixed(nowTest, ZoneOffset.UTC)
        val caHorsLigne = TestPki("CA Hors Ligne", "Org A")
        val caAppareils = TestPki("CA Appareils", "Org A")
        val certServeurTls = caAppareils.server("passerelle.exemple.org").certificate
        val certHl = caHorsLigne.server("passerelle.exemple.org").certificate
        val caAppPem = CertificateChainValidator.toPem(listOf(caAppareils.caCert))
        val caHlPem = CertificateChainValidator.toPem(listOf(caHorsLigne.caCert))
        val nonce = ByteArray(32) { 0x42 }
        val defi = ByteArray(32) { 0x24 }

        fun confianceJson(acAppPem: String = caAppPem, criticite: String = "standard", ctrl: String = "claude@serveur-a"): String =
            CanonicalJson.compact(
                linkedMapOf(
                    "v" to 1,
                    "organisations" to linkedMapOf(
                        "organisation-a" to linkedMapOf(
                            "ac_pem" to caHlPem,
                            "ac_appareils_pem" to acAppPem,
                            "revoquee" to false,
                        )
                    ),
                    "zones" to linkedMapOf(
                        "zone-a" to linkedMapOf(
                            "organisations" to listOf("organisation-a"),
                            "criticite" to criticite,
                            "controleurs" to linkedMapOf("organisation-a" to ctrl),
                        )
                    ),
                    "certificats_revoques" to emptyList<String>(),
                )
            )

        fun ouvrirAvec(corpsObj: Map<String, Any?>, certTls: X509Certificate): Pair<ResultatOuverture, Int> {
            val corpsBrut = CanonicalJson.compact(corpsObj)
            val preuve = InvitationCrypto.preuveServeur(cle, corpsBrut)
            val env = CanonicalJson.compact(
                linkedMapOf(
                    "corps" to corpsBrut,
                    "preuve" to Base64.getEncoder().encodeToString(preuve),
                )
            ).toByteArray(Charsets.UTF_8)
            var appelsCreationCle = 0
            val transport = object : TransportHttpsInscription {
                override fun postOuverture(url: String, chemin: String, corpsOctets: ByteArray, maxReponseOctets: Int) =
                    ReponseHttpsBrute(200, env, certTls)
                override fun postPinne(url: String, chemin: String, corpsOctets: ByteArray, caCert: X509Certificate, maxReponseOctets: Int) =
                    error("non appelé")
                override fun postMtls(url: String, chemin: String, corpsOctets: ByteArray, caCert: X509Certificate, identiteClient: ClientIdentity, alternateSigner: Provider?, maxReponseOctets: Int) =
                    error("non appelé")
            }
            val fournisseurCles = { machine: String ->
                object : FournisseurClesInscription {
                    override val identiteMachine = machine
                    override fun existe(alias: String) = false
                    override fun estInvalidee(alias: String) = false
                    override fun estCertifieeEnService(alias: String) = false
                    override fun assurerCleMaterielle(alias: String, defi: ByteArray): NiveauMaterielCle {
                        appelsCreationCle++
                        error("aucune clé ne doit être créée pendant ouvrir")
                    }
                    override fun niveauMateriel(alias: String): NiveauMaterielCle? = null
                    override fun construireCsrPem(alias: String): String = error("non appelé")
                    override fun clePublique(alias: String): PublicKey = error("non appelé")
                    override fun certificatActuel(alias: String): X509Certificate? = null
                    override fun importerChaine(alias: String, chaine: Array<X509Certificate>) = Unit
                }
            }
            val planif = object : PlanificateurRenouvellement {
                override fun planifier(alias: String, declencherA: Instant) = Unit
                override fun annuler(alias: String) = Unit
            }
            val rngFixe = object : SecureRandom() {
                override fun nextBytes(bytes: ByteArray) {
                    System.arraycopy(nonce, 0, bytes, 0, bytes.size)
                }
            }
            val lien = LienInvitation("https://passerelle.exemple.org:8443", codeInvitation, null)
            val res = ClientInscription(transport, fournisseurCles, { null }, planif, clockTest, rngFixe).ouvrir(lien)
            return res to appelsCreationCle
        }

        fun corpsValide(
            confiance: String = confianceJson(),
            sceau: String? = null,
            caPem: String = caAppPem,
            controleurGroupe: String? = null,
        ): LinkedHashMap<String, Any?> {
            val s = sceau ?: Base64.getEncoder().encodeToString(
                InvitationCrypto.sceauConfiance(cleTemoin, "organisation-a", controleurGroupe, confiance)
            )
            return linkedMapOf(
                "id" to "ABCD",
                "nonce" to Base64.getEncoder().encodeToString(nonce),
                "defi" to Base64.getEncoder().encodeToString(defi),
                "expire" to nowTest.plus(Duration.ofHours(1)).toString(),
                "type" to "telephone",
                "machine" to "mobile-a1",
                "ca_pem" to caPem,
                "zone" to "zone-a",
                "nom_zone" to "Zone A",
                "organisation" to "organisation-a",
                "nom_organisation" to "Org A",
                "criticite" to "standard",
                "controleur" to "claude@serveur-a",
                "controleur_groupe" to controleurGroupe,
                "acces" to listOf(linkedMapOf("hote" to "passerelle.exemple.org", "port" to 8883, "chemin" to "WAN_SANS_VPN", "priorite" to 1)),
                "attestations" to listOf("android"),
                "roles" to listOf("tls", "ordres"),
                "confiance" to confiance,
                "sceau" to s,
            )
        }

        val (okRes, okCles) = ouvrirAvec(corpsValide(), certServeurTls)
        assertTrue("ouverture valide avec confiance scellée v2 attendue, reçu : $okRes", okRes is ResultatOuverture.Pret)
        assertEquals(0, okCles)
        assertTrue((okRes as ResultatOuverture.Pret).ouverte.confianceJson.isNotBlank())

        // Ouverture valide pour un sous-contrôleur
        val (okSous, _) = ouvrirAvec(corpsValide(controleurGroupe = "claude@serveur-g"), certServeurTls)
        assertEquals("claude@serveur-g", (okSous as? ResultatOuverture.Pret)?.ouverte?.controleurGroupe)

        // Mauvais sceau : refus sceau_invalide et 0 clé créée
        val mauvaisSceau = Base64.getEncoder().encodeToString(ByteArray(32) { 1 })
        val (refSceau, clesSceau) = ouvrirAvec(corpsValide(sceau = mauvaisSceau), certServeurTls)
        assertEquals("sceau_invalide", (refSceau as? ResultatOuverture.Refus)?.erreur?.code)
        assertEquals(0, clesSceau)

        // Autorité hors ligne annoncée comme ca_pem : refus confiance_incoherente et 0 clé créée
        val (refHl, clesHl) = ouvrirAvec(corpsValide(caPem = caHlPem), certHl)
        assertEquals("confiance_incoherente", (refHl as? ResultatOuverture.Refus)?.erreur?.code)
        assertEquals(0, clesHl)

        // Confiance trop grande (> 32 Kio) : champ_invalide dans verifier_ouverture et confiance_trop_grande dans lire
        val tropGrande = confianceJson() + " ".repeat(33 * 1024)
        val (refGrande, clesGrande) = ouvrirAvec(corpsValide(confiance = tropGrande), certServeurTls)
        assertEquals("champ_invalide", (refGrande as? ResultatOuverture.Refus)?.erreur?.code)
        assertEquals(0, clesGrande)
        try {
            ConfianceAppareil.lire(tropGrande)
            fail("ConfianceAppareil.lire devait refuser > 32 Kio")
        } catch (e: ErreurFederationProtocole) {
            assertEquals("confiance_trop_grande", e.code)
        }

        // Champs confiance, sceau ou controleur_groupe absents : champ_invalide et 0 clé créée
        val sansConfiance = corpsValide().apply { remove("confiance") }
        val (refSansConf, clesSansConf) = ouvrirAvec(sansConfiance, certServeurTls)
        assertEquals("champ_invalide", (refSansConf as? ResultatOuverture.Refus)?.erreur?.code)
        assertEquals(0, clesSansConf)

        val sansSceau = corpsValide().apply { remove("sceau") }
        val (refSansSceau, clesSansSceau) = ouvrirAvec(sansSceau, certServeurTls)
        assertEquals("champ_invalide", (refSansSceau as? ResultatOuverture.Refus)?.erreur?.code)
        assertEquals(0, clesSansSceau)

        val sansCtrlGrp = corpsValide().apply { remove("controleur_groupe") }
        val (refSansCtrl, clesSansCtrl) = ouvrirAvec(sansCtrlGrp, certServeurTls)
        assertEquals("champ_invalide", (refSansCtrl as? ResultatOuverture.Refus)?.erreur?.code)
        assertEquals(0, clesSansCtrl)
    }
}
