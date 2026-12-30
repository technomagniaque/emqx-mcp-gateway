package ca.technomagniaque.agentbus.assistant

import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

class PolitiqueConfidentialiteA92Test {

    @Test
    fun politiqueConfidentialiteFrEtEnDecritStockage200DerniersMessagesEtEffacement() {
        val fichier = listOf(File("../docs/POLITIQUE-CONFIDENTIALITE.md"), File("docs/POLITIQUE-CONFIDENTIALITE.md"))
            .firstOrNull { it.isFile }
            ?: error("docs/POLITIQUE-CONFIDENTIALITE.md introuvable")
        val texte = fichier.readText(Charsets.UTF_8)

        val sepEn = texte.indexOf("## English")
        assertTrue("section anglaise attendue", sepEn > 0)
        val fr = texte.substring(0, sepEn)
        val en = texte.substring(sepEn)

        // Français : 200 derniers messages sur le téléphone + comment les effacer
        assertTrue(
            "A92 FR : doit mentionner le stockage local des 200 derniers messages",
            fr.contains("200") && fr.contains("messages", ignoreCase = true),
        )
        assertTrue(
            "A92 FR : doit expliquer comment effacer (Quitter cette zone, désinstallation, réglages Android)",
            fr.contains("Quitter cette zone") &&
                fr.contains("désinstallation", ignoreCase = true) &&
                fr.contains("réglages Android", ignoreCase = true),
        )

        // Anglais : 200 received messages locally + how to delete them
        assertTrue(
            "A92 EN : must mention local storage of the last 200 received messages",
            en.contains("200") && en.contains("messages", ignoreCase = true),
        )
        assertTrue(
            "A92 EN : must explain how to delete local messages and data (leave zone, uninstall, Android settings)",
            en.contains("Quitter cette zone") &&
                en.contains("uninstall", ignoreCase = true) &&
                en.contains("Android", ignoreCase = true) &&
                en.contains("storage", ignoreCase = true),
        )
    }
}
