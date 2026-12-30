package ca.technomagniaque.agentbus.federation

import ca.technomagniaque.agentbus.bus.TestVectors
import ca.technomagniaque.agentbus.bus.TestVectors.list
import ca.technomagniaque.agentbus.bus.TestVectors.obj
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import java.security.PublicKey
import java.util.Base64

/**
 * Rejeu strict des vecteurs partagés de `2031aaf` (`agent-bus/tests/vecteurs/federation-v1.json`) :
 * - `octets_signes` (octets exacts message et saut) ;
 * - `confiances.telephone_a` et `confiances_refusees` (22 cas) ;
 * - tous les cas `enveloppes` (173) qui concernent un téléphone (`chemin` reçu par un téléphone +
 *   `depot` d'un téléphone), avec liste explicite de chaque cas écarté et sa raison.
 */
class EnveloppeVecteursTest {

    private val vecteurs = obj(TestVectors.load("vecteurs-enveloppes-v1.json"))

    @Test
    fun vecteurs_octetsSignesExacts() {
        val os = obj(vecteurs["octets_signes"])
        val corps = os["corps"] as String
        val octetsMsgAttendus = Base64.getDecoder().decode(os["octets_message_b64"] as String)
        val octetsMsgReels = EnveloppeMessage.octetsMessage(corps)
        assertArrayEquals("octets_message exacts", octetsMsgAttendus, octetsMsgReels)

        val sigOrigineDer = Base64.getDecoder().decode(os["signature_origine"] as String)
        val saut = os["saut"] as String
        val octetsSautAttendus = Base64.getDecoder().decode(os["octets_saut_b64"] as String)
        val octetsSautReels = EnveloppeMessage.octetsSaut(corps, sigOrigineDer, saut)
        assertArrayEquals("octets_saut exacts", octetsSautAttendus, octetsSautReels)
    }

    @Test
    fun vecteurs_confianceTelephoneAEtConfiancesRefusees() {
        val confiances = obj(vecteurs["confiances"])
        val confTelA = ConfianceLocale.depuisJson(confiances["telephone_a"] as String)
        assertTrue(confTelA.organisations.containsKey("organisation-a"))
        assertTrue(confTelA.zones.containsKey("zone-a"))
        assertEquals(1, confTelA.zones.size)

        val confComplete = ConfianceLocale.depuisJson(confiances["complete"] as String)
        assertTrue(confComplete.zones.containsKey("zone-a"))
        assertTrue(confComplete.zones.containsKey("zone-b"))

        val refusees = list(vecteurs["confiances_refusees"])
        assertEquals(22, refusees.size)
        for (item in refusees.map { obj(it) }) {
            val nom = item["nom"] as String
            val texte = item["texte"] as String
            val attendu = obj(item["attendu"])
            val codeAttendu = attendu["code"] as String
            try {
                ConfianceLocale.depuisJson(texte)
                fail("confiance_refusee '$nom' devait être rejetée avec $codeAttendu")
            } catch (e: ErreurFederationProtocole) {
                assertEquals("confiance_refusee '$nom'", codeAttendu, e.code)
            }
        }
    }

    @Test
    fun vecteurs_enveloppesTelephoneEtInventaireCompletDes173Cas() {
        val confiances = obj(vecteurs["confiances"])
        val revocationsByNom = list(vecteurs["revocations"]).map { obj(it) }.associateBy { it["nom"] as String }
        val maintenantRef = LectureStricteProtocole.dateUtcStrict(vecteurs["maintenant"], "maintenant")
        val allEnvs = list(vecteurs["enveloppes"]).map { obj(it) }
        assertEquals(173, allEnvs.size)

        val joues = mutableListOf<String>()
        val ecartesParRaison = linkedMapOf<String, MutableList<String>>()

        for (c in allEnvs) {
            val nom = c["nom"] as String
            val reception = c["reception"] as String
            val moi = c["moi"] as? String
            val telephone = c["telephone"] as? String
            val rev = c["revocations"] as? String

            val raisonEcart = when {
                rev != null -> null
                reception == "depot" && (telephone != null || nom == "depot_d_un_telephone_au_connecteur") -> null
                reception == "chemin" && moi?.contains("/telephone-") == true -> null
                reception == "depot" -> "dépôt non-téléphone (agent/sous-contrôleur : telephone=null)"
                else -> "récepteur non-téléphone ($moi)"
            }

            if (raisonEcart != null) {
                ecartesParRaison.getOrPut(raisonEcart) { mutableListOf() }.add(nom)
                continue
            }

            joues += nom
            var conf = ConfianceLocale.depuisJson(confiances[c["confiance"] as String] as String)
            if (rev != null) {
                val revDoc = revocationsByNom.getValue(rev)["document"] as String
                val (appl, ecartees) = Revocations.appliquer(conf, listOf(revDoc), maintenantRef)
                assertTrue("liste de révocations '$rev' devait être retenue : $ecartees", ecartees.isEmpty())
                conf = appl
            }
            val envBrut = c["enveloppe"] as String
            val maintenant = LectureStricteProtocole.dateUtcStrict(c["maintenant"], "maintenant")
            val rejeu = RegistreAntiRejeu()
            val dejaVus = list(c["deja_vus"]).map { it as String }
            for (cle in dejaVus) {
                rejeu.marquerInitialPourTest(cle, Long.MAX_VALUE / 2)
            }
            val attendu = obj(c["attendu"])
            val valideAttendu = attendu["valide"] as Boolean

            if (valideAttendu) {
                val res = when {
                    reception == "depot" -> EnveloppeMessage.verifierDepot(
                        brut = envBrut,
                        confiance = conf,
                        zone = c["zone"] as String,
                        maintenant = maintenant,
                        telephone = telephone,
                        antiRejeu = rejeu,
                    )
                    moi!!.contains("/telephone-") -> EnveloppeMessage.verifierReceptionTelephone(
                        brut = envBrut,
                        confiance = conf,
                        moi = moi,
                        zone = c["zone"] as String,
                        deposant = c["deposant"] as? String,
                        maintenant = maintenant,
                        antiRejeu = rejeu,
                    )
                    else -> verifierReceptionRelaisPourVecteur(
                        brut = envBrut,
                        confiance = conf,
                        moi = moi,
                        zone = c["zone"] as? String,
                        deposant = c["deposant"] as? String,
                        maintenant = maintenant,
                        antiRejeu = rejeu,
                        versTelephone = c["vers_telephone"] as? Boolean ?: false,
                    )
                }
                val origAttendue = (attendu["origine_verifiee"] as? Boolean) ?: true
                assertEquals("origine_verifiee pour '$nom'", origAttendue, res.origineVerifiee)
                assertTrue(res.message.texte.startsWith("Bonjour, « ça » marche ? 🙂\n"))
            } else {
                val codeAttendu = attendu["code"] as String
                try {
                    when {
                        reception == "depot" -> EnveloppeMessage.verifierDepot(
                            brut = envBrut,
                            confiance = conf,
                            zone = c["zone"] as String,
                            maintenant = maintenant,
                            telephone = telephone,
                            antiRejeu = rejeu,
                        )
                        moi!!.contains("/telephone-") -> EnveloppeMessage.verifierReceptionTelephone(
                            brut = envBrut,
                            confiance = conf,
                            moi = moi,
                            zone = c["zone"] as String,
                            deposant = c["deposant"] as? String,
                            maintenant = maintenant,
                            antiRejeu = rejeu,
                        )
                        else -> verifierReceptionRelaisPourVecteur(
                            brut = envBrut,
                            confiance = conf,
                            moi = moi,
                            zone = c["zone"] as? String,
                            deposant = c["deposant"] as? String,
                            maintenant = maintenant,
                            antiRejeu = rejeu,
                            versTelephone = c["vers_telephone"] as? Boolean ?: false,
                        )
                    }
                    fail("vecteur '$nom' devait être refusé avec '$codeAttendu'")
                } catch (e: ErreurFederationProtocole) {
                    assertEquals("vecteur '$nom' : code refus attendu '$codeAttendu', reçu '${e.code}' (${e.message})", codeAttendu, e.code)
                }
            }
        }

        val totalEcartes = ecartesParRaison.values.sumOf { it.size }
        assertEquals(173, joues.size + totalEcartes)
        assertEquals(47, joues.size)
        println("ENVELOPPES_VECTEURS: joues=${joues.size}/173, ecartes=$totalEcartes")
        ecartesParRaison.forEach { (raison, noms) ->
            println("ECARTE ($raison) [${noms.size}]: ${noms.joinToString(", ")}")
        }
    }

    private fun verifierReceptionRelaisPourVecteur(
        brut: String,
        confiance: ConfianceLocale,
        moi: String,
        zone: String?,
        deposant: String?,
        maintenant: java.time.Instant,
        antiRejeu: RegistreAntiRejeu?,
        versTelephone: Boolean,
    ): EnveloppeVerifiee {
        val b = EnveloppeMessage.lireBrut(brut)
        val m = EnveloppeMessage.lireCorpsStrict(b.corps)
        val monCn = moi.substringAfter('/', "")
        val permis = setOf(
            TypeMembre.PASSERELLE,
            TypeMembre.CONNECTEUR,
            TypeMembre.AGENT,
            TypeMembre.CONTROLEUR,
            TypeMembre.SOUSCONTROLEUR,
        )
        val recepteur = LectureStricteProtocole.lireCnMembre(monCn, permis)
        val cibleTelephone = if (recepteur.type == TypeMembre.PASSERELLE) versTelephone else false
        if (recepteur.type != TypeMembre.PASSERELLE) {
            val zoneAttendue = zone ?: recepteur.nom
            if (m.zoneDestination != zoneAttendue) {
                LectureStricteProtocole.refus("ce message n'est pas pour cette zone", "zone_non_representee")
            }
        }
        if (cibleTelephone && m.nature == "ordre") {
            LectureStricteProtocole.refus("un téléphone ne reçoit jamais d'ordre", "pas_controleur")
        }
        confiance.zone(m.zoneDestination)
        confiance.exigerGestion(m.organisation, m.zoneOrigine)
        val auteur = EnveloppeMessage.verifierSignatureAuteur(b, m, confiance, maintenant)
        EnveloppeMessage.verifierDates(m, maintenant)
        val sauts = EnveloppeMessage.verifierSauts(b, m, confiance, maintenant)
        EnveloppeMessage.verifierPremierSaut(sauts.first(), m, auteur, confiance)
        EnveloppeMessage.verifierForme(sauts, moi, deposant)
        antiRejeu?.verifierEtEnregistrer(m.organisation, m.zoneOrigine, m.id, m.expire, maintenant)
        return EnveloppeVerifiee(m, auteur, sauts, origineVerifiee = true)
    }
}
