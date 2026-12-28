package ca.technomagniaque.agentbus.provisionnement

import ca.technomagniaque.agentbus.bus.CanonicalJson
import ca.technomagniaque.agentbus.bus.TestVectors
import ca.technomagniaque.agentbus.bus.TestVectors.list
import ca.technomagniaque.agentbus.bus.TestVectors.obj
import ca.technomagniaque.agentbus.crypto.NiveauMaterielCle
import ca.technomagniaque.agentbus.tls.ClientIdentity
import ca.technomagniaque.agentbus.tls.TestPki
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.security.Provider
import java.security.PublicKey
import java.security.SecureRandom
import java.security.cert.X509Certificate
import java.time.Clock
import java.time.Instant
import java.time.ZoneOffset
import java.util.Base64

/**
 * Vérification des vecteurs partagés `confiance_appareil` (20 réponses) et `serveurs_mqtt` (8 cas)
 * repris de `federation-v1.json`.
 */
class ConfianceAppareilVecteursTest {

    private val docConfiance = obj(TestVectors.load("vecteurs-confiance-appareil.json"))
    private val docServeurs = obj(TestVectors.load("vecteurs-serveurs-mqtt.json"))
    private val docInvitation = obj(TestVectors.load("vecteurs-federation-invitation.json"))

    private val maintenant = Instant.parse(docConfiance["maintenant"] as String)
    private val clock = Clock.fixed(maintenant, ZoneOffset.UTC)
    private val codeInvitation = obj(docInvitation["invitation"])["code"] as String

    @Test
    fun vecteursConfianceAppareilEtServeursMqttSontPresents() {
        val ca = obj(docConfiance["confiance_appareil"])
        assertEquals(20, list(ca["reponses"]).size)
        assertEquals(8, list(docServeurs["serveurs_mqtt"]).size)
    }

    @Test
    fun ouvrirAccepteChampsDeConfianceScelleePourTelephoneEtZoneADeux() {
        val ca = obj(docConfiance["confiance_appareil"])
        val reponses = list(ca["reponses"]).map { obj(it) }.associateBy { it["nom"] as String }
        val cle = InvitationCrypto.deriverCle(codeInvitation)

        for (nom in listOf("telephone", "zone_a_deux")) {
            val cas = reponses.getValue(nom)
            val corpsBrut = cas["corps"] as String
            val corps = CanonicalJson.parseStrictObject(corpsBrut)
            val nonceBytes = Base64.getDecoder().decode(corps["nonce"] as String)
            val preuve = InvitationCrypto.preuveServeur(cle, corpsBrut)
            val enveloppe = CanonicalJson.compact(
                linkedMapOf(
                    "corps" to corpsBrut,
                    "preuve" to Base64.getEncoder().encodeToString(preuve),
                )
            ).toByteArray(Charsets.UTF_8)

            val certFactice = TestPki("CA Test", "Org").server("passerelle.exemple.org").certificate
            var appelsCreationCle = 0
            val transport = object : TransportHttpsInscription {
                override fun postOuverture(url: String, chemin: String, corpsOctets: ByteArray, maxReponseOctets: Int) =
                    ReponseHttpsBrute(200, enveloppe, certFactice)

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
                    System.arraycopy(nonceBytes, 0, bytes, 0, bytes.size)
                }
            }
            val lien = LienInvitation(
                serveurUrl = "https://passerelle.exemple.org:8443",
                code = codeInvitation,
                empreinteAc = null,
            )
            val res = ClientInscription(transport, fournisseurCles, { null }, planif, clock, rngFixe).ouvrir(lien)
            val detail = (res as? ResultatOuverture.Refus)?.detailTechnique.orEmpty()
            assertFalse("cas '$nom' refusé sur la forme des champs : $detail", detail.contains("champs exacts attendus"))
            assertEquals("cas '$nom' ne doit créer aucune clé", 0, appelsCreationCle)
            assertTrue("cas '$nom' attendu au-delà du contrôle de schéma (reçu : $res)", res is ResultatOuverture.Refus && detail.isNotEmpty())
        }
    }
}
