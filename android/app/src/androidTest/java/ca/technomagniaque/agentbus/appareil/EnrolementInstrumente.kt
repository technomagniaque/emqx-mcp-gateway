package ca.technomagniaque.agentbus.appareil

import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import ca.technomagniaque.agentbus.crypto.Enrolement
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeTrue
import org.junit.Test
import org.junit.runner.RunWith

/**
 * Étapes d'enrôlement lancées par `pixel-reinstaller.sh` (jamais par un simple `connectedAndroidTest` :
 * chaque étape exige l'argument `etape`).
 *
 * ```
 * am instrument -w -r -e etape preparer -e defi <hex> \
 *   -e class ca.technomagniaque.agentbus.appareil.EnrolementInstrumente#preparer \
 *   ca.technomagniaque.agentbus.test/androidx.test.runner.AndroidJUnitRunner
 * ```
 */
@RunWith(AndroidJUnit4::class)
class EnrolementInstrumente {

    private val enrolement by lazy {
        Enrolement(InstrumentationRegistry.getInstrumentation().targetContext)
    }

    private fun verdict(lignes: List<Enrolement.Ligne>) {
        lignes.forEach { Rapport.ligne(it.toString()) }
        val ko = lignes.filterNot { it.ok }
        assertTrue("étapes en échec : ${ko.joinToString(" | ") { it.texte }}", ko.isEmpty())
    }

    @Test
    fun etat() {
        assumeTrue(Rapport.argument("etape") == "etat")
        // L'état est un constat : il ne fait pas échouer le test (le script lit les lignes).
        enrolement.etat().forEach { Rapport.ligne(it.toString()) }
    }

    @Test
    fun preparer() {
        assumeTrue(Rapport.argument("etape") == "preparer")
        val hex = Rapport.argument("defi") ?: error("argument defi manquant")
        require(hex.matches(Regex("^[0-9a-f]{64}$"))) { "défi invalide" }
        val defi = ByteArray(32) { i -> hex.substring(2 * i, 2 * i + 2).toInt(16).toByte() }
        verdict(enrolement.preparer(defi))
    }

    @Test
    fun importer() {
        assumeTrue(Rapport.argument("etape") == "importer")
        verdict(enrolement.importer())
    }
}
