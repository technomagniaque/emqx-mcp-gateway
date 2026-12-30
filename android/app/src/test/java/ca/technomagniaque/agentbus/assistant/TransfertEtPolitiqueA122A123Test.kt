package ca.technomagniaque.agentbus.assistant

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import javax.xml.parsers.DocumentBuilderFactory

/**
 * A122 et A123 :
 * - le manifeste fusionné (release et debug) référence `android:dataExtractionRules`
 *   qui exclut tous les domaines pour `cloud-backup` ET `device-transfer` ;
 * - la politique de confidentialité (FR et EN) couvre le blocage du transfert direct,
 *   les messages et ordres envoyés en attente (avec leur durée), le suivi des ordres,
 *   ainsi que les emplacements prévus pour la date et le contact.
 */
class TransfertEtPolitiqueA122A123Test {

    companion object {
        val DOMAINES_ATTENDUS = setOf("root", "file", "database", "sharedpref", "external")
    }

    private fun verifierManifesteRules(manifestFile: File, variante: String) {
        assertTrue("manifeste fusionné $variante introuvable (${manifestFile.path})", manifestFile.isFile)
        val doc = DocumentBuilderFactory.newInstance().newDocumentBuilder().parse(manifestFile)
        val app = doc.getElementsByTagName("application").item(0)
        assertNotNull("balise <application> absente ($variante)", app)
        val attrs = app.attributes
        assertEquals("allowBackup doit valoir false ($variante)", "false", attrs.getNamedItem("android:allowBackup")?.nodeValue)
        val ref = attrs.getNamedItem("android:dataExtractionRules")?.nodeValue
        assertEquals(
            "A122 : android:dataExtractionRules doit référencer @xml/data_extraction_rules ($variante)",
            "@xml/data_extraction_rules",
            ref,
        )
    }

    @Test
    fun manifestesFusionnesEtFichierDataExtractionRulesExcluentTousLesDomaines() {
        verifierManifesteRules(
            File("build/intermediates/merged_manifest/release/processReleaseMainManifest/AndroidManifest.xml"),
            "release",
        )
        verifierManifesteRules(
            File("build/intermediates/merged_manifest/debug/processDebugMainManifest/AndroidManifest.xml"),
            "debug",
        )

        val rulesFile = File("src/main/res/xml/data_extraction_rules.xml")
        assertTrue("A122 : ${rulesFile.path} doit exister", rulesFile.isFile)
        val doc = DocumentBuilderFactory.newInstance().newDocumentBuilder().parse(rulesFile)
        for (section in listOf("cloud-backup", "device-transfer")) {
            val nodes = doc.getElementsByTagName(section)
            assertEquals("A122 : une seule section <$section> attendue", 1, nodes.length)
            val excludes = mutableSetOf<String>()
            val children = nodes.item(0).childNodes
            for (i in 0 until children.length) {
                val n = children.item(i)
                if (n.nodeName == "exclude") {
                    val dom = n.attributes.getNamedItem("domain")?.nodeValue
                    val path = n.attributes.getNamedItem("path")?.nodeValue
                    if (dom != null && path == ".") excludes += dom
                }
            }
            assertEquals(
                "A122 : <$section> doit exclure tous les domaines avec path='.'",
                DOMAINES_ATTENDUS,
                excludes,
            )
        }
    }

    @Test
    fun politiqueFrEtEnCouvreTransfertMessagesEnvoyesDureeSuiviDateEtContact() {
        val fichier = listOf(File("../docs/POLITIQUE-CONFIDENTIALITE.md"), File("docs/POLITIQUE-CONFIDENTIALITE.md"))
            .firstOrNull { it.isFile }
            ?: error("docs/POLITIQUE-CONFIDENTIALITE.md introuvable")
        val texte = fichier.readText(Charsets.UTF_8)
        val sepEn = texte.indexOf("## English")
        assertTrue("section anglaise attendue", sepEn > 0)
        val fr = texte.substring(0, sepEn)
        val en = texte.substring(sepEn)

        // FR
        assertTrue("A122 FR : doit mentionner dataExtractionRules et le transfert direct", fr.contains("dataExtractionRules") && fr.contains("transfert", ignoreCase = true))
        assertTrue("A123 FR : doit mentionner les messages et ordres envoyés", fr.contains("messages et ordres envoyés", ignoreCase = true))
        assertTrue("A123 FR : doit préciser la durée de conservation en file", fr.contains("10 minutes") && fr.contains("12 minutes"))
        assertTrue("A123 FR : doit mentionner le suivi des ordres", fr.contains("suivi des ordres", ignoreCase = true))
        assertTrue("A123 FR : doit prévoir la date et le contact", fr.contains("Date", ignoreCase = true) && fr.contains("Contact", ignoreCase = true) && fr.contains("À RENSEIGNER"))

        // EN
        assertTrue("A122 EN : must mention dataExtractionRules and device transfer", en.contains("dataExtractionRules") && en.contains("transfer", ignoreCase = true))
        assertTrue("A123 EN : must mention sent messages and orders", en.contains("sent messages and orders", ignoreCase = true))
        assertTrue("A123 EN : must specify retention duration", en.contains("10 minutes") && en.contains("12 minutes"))
        assertTrue("A123 EN : must mention order tracking", en.contains("order tracking", ignoreCase = true))
        assertTrue("A123 EN : must include date and contact placeholders", en.contains("Date", ignoreCase = true) && en.contains("Contact", ignoreCase = true) && en.contains("TO BE COMPLETED"))
    }
}
