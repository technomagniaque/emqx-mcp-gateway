package ca.technomagniaque.agentbus.ui

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import javax.xml.parsers.DocumentBuilderFactory

/**
 * A121 : l'application possède une icône adaptative (`ic_launcher` / `ic_launcher_round`)
 * avec arrière-plan, premier plan et couche monochrome, déclarée dans le manifeste fusionné.
 */
class IconeAdaptativeA121Test {

    private fun verifierManifesteIcones(manifestFile: File, variante: String) {
        assertTrue("manifeste fusionné $variante introuvable (${manifestFile.path})", manifestFile.isFile)
        val doc = DocumentBuilderFactory.newInstance().newDocumentBuilder().parse(manifestFile)
        val app = doc.getElementsByTagName("application").item(0)
        assertNotNull("balise <application> absente ($variante)", app)
        val attrs = app.attributes
        assertEquals(
            "A121 : android:icon manquant ou inattendu ($variante)",
            "@mipmap/ic_launcher",
            attrs.getNamedItem("android:icon")?.nodeValue,
        )
        assertEquals(
            "A121 : android:roundIcon manquant ou inattendu ($variante)",
            "@mipmap/ic_launcher_round",
            attrs.getNamedItem("android:roundIcon")?.nodeValue,
        )
    }

    @Test
    fun iconeAdaptativeEtMonochromePresentesEtDeclareesDansManifestes() {
        verifierManifesteIcones(
            File("build/intermediates/merged_manifest/release/processReleaseMainManifest/AndroidManifest.xml"),
            "release",
        )
        verifierManifesteIcones(
            File("build/intermediates/merged_manifest/debug/processDebugMainManifest/AndroidManifest.xml"),
            "debug",
        )

        val dbf = DocumentBuilderFactory.newInstance()
        for (nom in listOf("ic_launcher.xml", "ic_launcher_round.xml")) {
            val f = File("src/main/res/mipmap-anydpi-v26/$nom")
            assertTrue("A121 : ${f.path} attendu", f.isFile)
            val doc = dbf.newDocumentBuilder().parse(f)
            assertEquals("adaptive-icon", doc.documentElement.tagName)
            assertEquals(1, doc.getElementsByTagName("background").length)
            assertEquals(1, doc.getElementsByTagName("foreground").length)
            assertEquals(1, doc.getElementsByTagName("monochrome").length)
        }

        for (drawable in listOf(
            "ic_launcher_background.xml",
            "ic_launcher_foreground.xml",
            "ic_launcher_monochrome.xml",
        )) {
            val f = File("src/main/res/drawable/$drawable")
            assertTrue("A121 : ${f.path} attendu", f.isFile)
            val doc = dbf.newDocumentBuilder().parse(f)
            assertEquals("vector", doc.documentElement.tagName)
        }
    }
}
