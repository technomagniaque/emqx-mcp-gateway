package ca.technomagniaque.agentbus.construction

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

class ConstructionP8Test {

    private fun racineAndroid(): File = File("..").canonicalFile

    @Test
    fun dockerfileVerifieEmpreintesSha256GradleEtOutilsAndroid() {
        val dockerfile = File(racineAndroid(), "Dockerfile")
        assertTrue("Dockerfile introuvable : $dockerfile", dockerfile.isFile)
        val txt = dockerfile.readText(Charsets.UTF_8)

        assertTrue(
            "A73 : Dockerfile doit vérifier les archives téléchargées via sha256sum -c",
            txt.contains("sha256sum -c"),
        )
        assertTrue(
            "A73 : l'empreinte SHA-256 épinglée de Gradle 9.3.1 doit figurer dans Dockerfile",
            txt.contains("b266d5ff6b90eada6dc3b20cb090e3731302e553a27c5d3e4df1f0d76beaff06"),
        )
        assertTrue(
            "A73 : l'empreinte SHA-256 des commandlinetools Android doit être déclarée",
            txt.contains("CMDLINE_TOOLS_SHA256="),
        )
    }

    @Test
    fun verificationDesDependancesGradleEstActive() {
        val meta = File(racineAndroid(), "gradle/verification-metadata.xml")
        assertTrue("A73 : gradle/verification-metadata.xml doit exister : $meta", meta.isFile)
        val txt = meta.readText(Charsets.UTF_8)
        assertTrue("sha256 attendu dans verification-metadata.xml", txt.contains("<sha256 value="))
        assertTrue("verification-metadata doit couvrir org.bouncycastle", txt.contains("org.bouncycastle"))
        assertTrue("verification-metadata doit couvrir com.hivemq", txt.contains("com.hivemq"))
        assertFalse("pas de contournement verify-signatures=false attendu", txt.contains("verify-signatures=\"false\""))
    }

    @Test
    fun documentsProduitSontAJourAvecContratEtOutilsActuels() {
        val fiche = File(racineAndroid(), "docs/FICHE-GOOGLE-PLAY.md").readText(Charsets.UTF_8)
        val prov = File(racineAndroid(), "docs/PROVISIONING-PROXY-MQTT.md").readText(Charsets.UTF_8)

        for (obsolete in listOf("agentbus://", "AdaptateurAppFunctions", "lister_agents", "lire_supervision", "AGP = 8.9.1", "compileSdk = 36")) {
            assertFalse("A73 : FICHE-GOOGLE-PLAY.md contient encore '$obsolete'", fiche.contains(obsolete))
            assertFalse("A73 : PROVISIONING-PROXY-MQTT.md contient encore '$obsolete'", prov.contains(obsolete))
        }
        assertTrue("FICHE-GOOGLE-PLAY.md doit mentionner compileSdk = 37", fiche.contains("37"))
        assertTrue("FICHE-GOOGLE-PLAY.md doit mentionner AgentBusAppFunctionsEntryPoint ou AgentBusAppFunctionsService", fiche.contains("AgentBusAppFunctions"))
        assertTrue("PROVISIONING-PROXY-MQTT.md doit documenter le lien HTTPS", prov.contains("https://"))
    }

    @Test
    fun aucunResteAdbDansBuildDockerSrcDebugEtGradle() {
        val fichiers = listOf(
            File(racineAndroid(), "build-docker.sh"),
            File(racineAndroid(), "app/src/debug/AndroidManifest.xml"),
            File("build.gradle.kts"),
        )
        for (f in fichiers) {
            assertTrue("Fichier manquant : $f", f.isFile)
            assertFalse(
                "A73 : aucun reste d'adb dans ${f.name}",
                Regex("""\badb\b""", RegexOption.IGNORE_CASE).containsMatchIn(f.readText(Charsets.UTF_8)),
            )
        }
    }
}
