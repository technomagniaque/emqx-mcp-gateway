package ca.technomagniaque.agentbus.bus

import ca.technomagniaque.agentbus.bus.TestVectors.list
import ca.technomagniaque.agentbus.bus.TestVectors.obj
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/** Le Kotlin doit reproduire exactement `json_canonique`, `sha256_json` et `chaine_signee` du code Python. */
class CanonicalJsonTest {

    private val vecteurs = list(TestVectors.load("vecteurs-signature.json"))

    @Test
    fun vecteursDuCoordinateurEtCasLimites() {
        assertEquals(4, vecteurs.size)
        for (v in vecteurs.map { obj(it) }) {
            val payload = obj(v["payload"])
            val params = obj(v["params"])
            assertEquals(v["json_canonique"], OrderSignature.jsonCanonique(payload))
            assertEquals(v["sha256_json"], OrderSignature.sha256Json(payload))
            assertEquals(
                v["chaine_signee"],
                OrderSignature.chaineSignee(payload, params["expires_at"] as String, params["cert_sha256"] as String),
            )
        }
    }

    @Test
    fun hachesAttendusParLeCoordinateur() {
        val attendus = listOf(
            "ded38e1784bd7ce66d5a1b39cfdf809fad0eacadd0281e15db12376ff48b43cf",
            "616a92f4d33d0d2cd4b806b7ed28c382e5cc9ab85105cac1925d5d10583781f9",
            "3301ff16474941f00f941e61aaedbd3fecdaae43a60c824fe85d9c90af802296",
        )
        attendus.forEachIndexed { i, h -> assertEquals(h, OrderSignature.sha256Json(obj(obj(vecteurs[i])["payload"]))) }
    }

    @Test
    fun reprDesFlottantsCommePython() {
        val cas = mapOf(
            2.5 to "2.5", 0.1 to "0.1", 100.0 to "100.0", 1e16 to "1e+16", 1e15 to "1000000000000000.0",
            1e-5 to "1e-05", 1e-4 to "0.0001", -0.0 to "-0.0", 5e-324 to "5e-324",
            1.7976931348623157e308 to "1.7976931348623157e+308", 0.30000000000000004 to "0.30000000000000004",
            123456789.125 to "123456789.125", -1.25e-6 to "-1.25e-06", 1.5e300 to "1.5e+300",
        )
        for ((d, s) in cas) assertEquals("repr($d)", s, CanonicalJson.pythonFloatRepr(d))
    }

    @Test
    fun triParPointDeCode() {
        // U+FFFF avant U+1F600 (Python), alors que String.compareTo les inverse (unités UTF-16)
        assertTrue(CanonicalJson.compareCodePoints("￿", "😀") < 0)
        assertTrue("￿".compareTo("😀") > 0)
    }

    @Test
    fun aller_retour() {
        for (v in vecteurs.map { obj(it) }) {
            val canon = v["json_canonique"] as String
            assertEquals(canon, CanonicalJson.canonical(CanonicalJson.parse(canon)))
        }
    }

    @Test
    fun vecteursLectureJsonStrict0238261() {
        val doc = obj(TestVectors.load("vecteurs-federation-invitation.json"))
        val cas = list(doc["lecture_json"])
        assertEquals(25, cas.size)
        for (c in cas.map { obj(it) }) {
            val nom = c["nom"] as String
            val brut = c["texte"] as String
            val attendu = obj(c["attendu"])
            val valide = attendu["valide"] as Boolean
            if (valide) {
                val parsed = CanonicalJson.parseStrictObject(brut)
                assertTrue("$nom devrait être accepté", parsed.isNotEmpty())
            } else {
                var rejete = false
                try {
                    CanonicalJson.parseStrictObject(brut)
                } catch (_: Exception) {
                    rejete = true
                }
                assertTrue("lecture_json '$nom' ($brut) devait être refusé", rejete)
            }
        }
    }
}
