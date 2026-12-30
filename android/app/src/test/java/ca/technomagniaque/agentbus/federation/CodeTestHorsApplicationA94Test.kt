package ca.technomagniaque.agentbus.federation

import ca.technomagniaque.agentbus.ui.MaCleOrdresActivity
import ca.technomagniaque.agentbus.ui.MainActivity
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

/**
 * A94 : le code réservé aux essais (`verifierPourTestVecteur`, les hooks `*PourTest` des
 * écrans `MainActivity` / `MaCleOrdresActivity`, et `ClesOrdres.kt` non utilisé en production)
 * ne doit plus figurer dans les sources publiées (`src/main`).
 */
class CodeTestHorsApplicationA94Test {

    private fun trouverRacineApp(): File {
        var cur = File(System.getProperty("user.dir") ?: ".").canonicalFile
        repeat(5) {
            if (File(cur, "src/main/java/ca/technomagniaque/agentbus").isDirectory) return cur
            val sub = File(cur, "app")
            if (File(sub, "src/main/java/ca/technomagniaque/agentbus").isDirectory) return sub
            cur = cur.parentFile ?: return cur
        }
        error("racine du module :app introuvable depuis ${System.getProperty("user.dir")}")
    }

    @Test
    fun a94_aucunCodeTestVecteurOuPourTestDansEcransNiClesOrdresDansMain() {
        val appDir = trouverRacineApp()
        val clesMain = File(appDir, "src/main/java/ca/technomagniaque/agentbus/federation/ClesOrdres.kt")
        val clesTest = File(appDir, "src/test/java/ca/technomagniaque/agentbus/federation/ClesOrdres.kt")
        assertFalse(
            "A94 : ClesOrdres.kt ne doit plus être présent dans src/main",
            clesMain.exists(),
        )
        assertTrue(
            "A94 : ClesOrdres.kt doit être déplacé dans src/test",
            clesTest.exists(),
        )

        val methodesEnveloppe = EnveloppeMessage::class.java.declaredMethods.map { it.name }
        assertFalse(
            "A94 : EnveloppeMessage ne doit plus exposer verifierPourTestVecteur",
            methodesEnveloppe.any { it.contains("PourTest", ignoreCase = true) },
        )

        val membresMain = MainActivity::class.java.declaredFields.map { it.name } +
            MainActivity::class.java.declaredMethods.map { it.name } +
            MainActivity.Companion::class.java.declaredFields.map { it.name } +
            MainActivity.Companion::class.java.declaredMethods.map { it.name }
        assertFalse(
            "A94 : MainActivity ne doit contenir aucun champ ou méthode *PourTest : ${membresMain.filter { it.contains("PourTest", ignoreCase = true) }}",
            membresMain.any { it.contains("PourTest", ignoreCase = true) },
        )

        val membresMaCle = MaCleOrdresActivity::class.java.declaredFields.map { it.name } +
            MaCleOrdresActivity::class.java.declaredMethods.map { it.name } +
            MaCleOrdresActivity.Companion::class.java.declaredFields.map { it.name } +
            MaCleOrdresActivity.Companion::class.java.declaredMethods.map { it.name }
        assertFalse(
            "A94 : MaCleOrdresActivity ne doit contenir aucun champ ou méthode *PourTest : ${membresMaCle.filter { it.contains("PourTest", ignoreCase = true) }}",
            membresMaCle.any { it.contains("PourTest", ignoreCase = true) },
        )
    }
}
