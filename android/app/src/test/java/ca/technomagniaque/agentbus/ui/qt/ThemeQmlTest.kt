package ca.technomagniaque.agentbus.ui.qt

import ca.technomagniaque.agentbus.bus.CanonicalJson
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import kotlin.math.pow

/** Règles du thème lues dans les sources QML : contraste, couleurs, texte brut, modules permis. */
class ThemeQmlTest {

    private val racine = File("../qt-aar/qml")
    private val theme = File(racine, "theme/Theme.qml").readText()
    private val fichiers = racine.walkTopDown().filter { it.extension == "qml" }.toList()

    private fun sansCommentaires(f: File) = f.readLines().filterNot { it.trimStart().startsWith("//") }.joinToString("\n")

    private fun couleur(nom: String, sombre: Boolean): String {
        val d = Regex("property color $nom: (.+)").find(theme)?.groupValues?.get(1) ?: error("couleur $nom absente")
        val valeurs = Regex("\"(#[0-9A-F]{6})\"").findAll(d).map { it.groupValues[1] }.toList()
        return if (valeurs.size == 1 || sombre) valeurs[0] else valeurs[1]
    }

    private fun luminance(hex: String): Double {
        val (r, v, b) = listOf(1, 3, 5).map { i ->
            val c = hex.substring(i, i + 2).toInt(16) / 255.0
            if (c <= 0.04045) c / 12.92 else ((c + 0.055) / 1.055).pow(2.4)
        }
        return 0.2126 * r + 0.7152 * v + 0.0722 * b
    }

    private fun contraste(a: String, b: String): Double {
        val (x, y) = listOf(luminance(a), luminance(b)).sortedDescending()
        return (x + 0.05) / (y + 0.05)
    }

    @Test
    fun contrasteDeChaqueCoupleTexteEtFond() {
        val surfaces = listOf("fond", "carte", "cartePressee", "champ", "champPresse", "champInactif")
        val textes = listOf("texte", "texteSecondaire", "texteInactif", "texteAccent", "erreur", "attention", "succes")
        val couples = textes.flatMap { t -> surfaces.map { t to it } } + listOf(
            "texteSurAccent" to "accent",
            "texteSurAccent" to "accentPresse",
            "texteSurAccentInactif" to "accentInactif",
        )
        val faibles = listOf(true, false).flatMap { sombre ->
            couples.mapNotNull { (t, f) ->
                val c = contraste(couleur(t, sombre), couleur(f, sombre))
                if (c < 4.5) "$t sur $f (${if (sombre) "sombre" else "clair"}) : %.2f".format(c) else null
            }
        }
        assertEquals("contraste sous 4,5:1", emptyList<String>(), faibles)
    }

    @Test
    fun couleursImposeesParLeCahier() {
        val attendu = mapOf(
            "fond" to ("#141318" to "#F5F4F7"), "carte" to ("#212026" to "#FFFFFF"), "champ" to ("#26252B" to "#FDFDFD"),
            "texte" to ("#F1F0F4" to "#17151C"), "texteSecondaire" to ("#B5B3BC" to "#54525B"),
            "accent" to ("#7B3CFF" to "#7B3CFF"), "texteAccent" to ("#B48CFF" to "#6A2FE6"),
            "erreur" to ("#FF6B85" to "#C4264B"), "attention" to ("#FFC857" to "#945E00"), "succes" to ("#5FE0A1" to "#0E7A47"),
        )
        attendu.forEach { (nom, v) -> assertEquals(nom, v, couleur(nom, true) to couleur(nom, false)) }
    }

    @Test
    fun aucuneCouleurHorsDuTheme() {
        val motif = Regex("\"#[0-9A-Fa-f]{3,8}\"|Qt\\.(rgba|hsla|hsva|lighter|darker|alpha|tint)\\(|color: *\"")
        val fautes = fichiers.filter { it.name != "Theme.qml" }.flatMap { f ->
            motif.findAll(sansCommentaires(f)).map { "${f.name} : ${it.value}" }
        }
        assertEquals(emptyList<String>(), fautes)
    }

    @Test
    fun texteBrutPartout() {
        fichiers.filter { it.name != "Texte.qml" }.forEach { f ->
            val s = sansCommentaires(f)
            assertTrue("${f.name} : utiliser Texte, pas Text ni Label", !Regex("(?m)^\\s*(Text|Label) \\{").containsMatchIn(s))
            assertTrue("${f.name} : format de texte", !Regex("textFormat:\\s*+(?!TextEdit\\.PlainText|Text\\.PlainText)").containsMatchIn(s))
        }
        assertTrue(File(racine, "theme/Texte.qml").readText().contains("textFormat: Text.PlainText"))
    }

    @Test
    fun modulesPermisSeulement() {
        val permis = setOf(
            "QtQuick", "QtQuick.Layouts", "QtQuick.Templates", "QtQuick.Controls.Basic", "QtQuick.Controls.impl",
            "QtQuick.Window", "AgentBusQt",
        )
        val importes = fichiers.flatMap { f -> Regex("(?m)^import ([A-Za-z.]+)").findAll(f.readText()).map { it.groupValues[1] } }
        assertEquals(emptySet<String>(), importes.toSet() - permis)
        val reseau = fichiers.filter { Regex("XMLHttpRequest|https?://|WebSocket|createQmlObject").containsMatchIn(sansCommentaires(it)) }.map { it.name }
        assertEquals("aucun accès réseau ni code QML fabriqué", emptyList<String>(), reseau - "Textes.qml")
    }

    @Test
    fun chaqueFichierEstDansLeModuleCMake() {
        val cmake = File("../qt-aar/CMakeLists.txt").readText()
        val absents = racine.walkTopDown().filter { it.extension in setOf("qml", "js", "svg", "ttf") }
            .map { "qml/" + it.relativeTo(racine).path }.filterNot { cmake.contains(it) }.toList()
        assertEquals(emptyList<String>(), absents)
        assertTrue(!cmake.contains("Qt6::Network"))
    }

    @Test
    fun nomDuThemeDOrigineSeulementDansLesLicences() {
        val visibles = fichiers.filter { it.name != "Textes.qml" && sansCommentaires(it).contains("raye", ignoreCase = true) }
        assertEquals(emptyList<String>(), visibles.map { it.name })
        assertTrue(File(racine, "theme/ORIGINE.md").readText().contains("18a7a9820d635df6eff5ee88123afcc9a1e17e8e"))
        assertTrue(File(racine, "theme/polices/OFL-Inter.txt").readText().contains("SIL OPEN FONT LICENSE", ignoreCase = true))
    }

    @Test
    fun textesDeLicenceIdentiquesAuxFichiersDuDepot() {
        val js = File(racine, "licences/textes.js").readText()
        val embarques = Regex("texte: (\".*\") \\},").findAll(js).map { CanonicalJson.parse(it.groupValues[1]) }.toList()
        val attendus = listOf(File("../LICENSE"), File(racine, "licences/LGPL-3.0.txt"), File(racine, "theme/polices/OFL-Inter.txt"))
            .map { it.readText().trim() }
        assertEquals(attendus, embarques)
    }

    @Test
    fun fondAndroidIdentiqueAuTheme() {
        val xml = File("src/essaiQt/res/values/colors.xml").readText()
        assertTrue(xml.contains("interface_qt_fond_sombre\">${couleur("fond", true)}<"))
        assertTrue(xml.contains("interface_qt_fond_clair\">${couleur("fond", false)}<"))
    }

    @Test
    fun actionsDeLEcranToutesConnuesDeKotlin() {
        val demandees = fichiers.flatMap { f -> Regex("action: \"([a-z_]+)\"").findAll(f.readText()).map { it.groupValues[1] } }.toSet()
        assertEquals(
            setOf("scanner_qr", "verifier_lien", "verifier_code", "rejoindre", "envoyer_message", "ouvrir_cle_ordres", "ouvrir_ancienne_interface"),
            demandees,
        )
    }

    @Test
    fun greffonsQtSuperflusExclusDeCMakeEtPackaging() {
        val cmake = File("../qt-aar/CMakeLists.txt").readText()
        val gradle = File("build.gradle.kts").readText()
        val buildAar = File("../qt-aar/build-aar.sh").readText()
        val buildApk = File("../build-essai-qt-docker.sh").readText()

        assertTrue("CMake doit exclure iconengines", cmake.contains("iconengines"))
        val cibles = listOf(
            "Qt6::QGifPlugin",
            "Qt6::QICOPlugin",
            "Qt6::QJpegPlugin",
            "Qt6::QOffscreenIntegrationPlugin",
            "Qt6::QMinimalIntegrationPlugin",
        )
        cibles.forEach { assertTrue("CMake doit exclure $it", cmake.contains(it)) }

        val motifs = listOf("qgif", "qico", "qjpeg", "qoffscreen", "qminimal", "qsvgicon")
        motifs.forEach { m ->
            assertTrue("build.gradle.kts doit exclure $m", gradle.contains(m))
            assertTrue("build-aar.sh doit rejeter $m", buildAar.contains(m))
            assertTrue("build-essai-qt-docker.sh doit rejeter $m", buildApk.contains(m))
        }
    }

    @Test
    fun composantsEtIconesInutilisesExplicitementSignales() {
        val ecransEtRacine = listOf(File(racine, "Principal.qml")) +
            File(racine, "ecrans").listFiles().orEmpty().filter { it.extension == "qml" }
        val composantsTheme = File(racine, "theme").listFiles().orEmpty().filter { it.extension == "qml" }
        val textesTous = (ecransEtRacine + composantsTheme).associateWith { sansCommentaires(it) }

        val composantsInutilises = composantsTheme.filter { comp ->
            val nom = comp.nameWithoutExtension
            val motif = Regex("\\b$nom\\b")
            textesTous.entries.none { (f, contenu) -> f != comp && motif.containsMatchIn(contenu) }
        }.map { it.name }.toSet()

        val iconesInutilisees = File(racine, "theme/icones").listFiles().orEmpty()
            .filter { it.extension == "svg" }
            .filter { icone ->
                val nom = icone.nameWithoutExtension
                val motif = Regex("\"$nom\"")
                textesTous.values.none { motif.containsMatchIn(it) }
            }.map { it.name }.toSet()

        assertEquals(
            "Tout composant ou icône inutilisé doit être explicitement signalé (ou retiré de cette liste s'il devient utilisé)",
            setOf("Interrupteur.qml", "coche.svg"),
            composantsInutilises + iconesInutilisees,
        )

        val origine = File(racine, "theme/ORIGINE.md").readText()
        assertTrue(
            "ORIGINE.md doit signaler explicitement qu'Interrupteur.qml est inutilisé",
            Regex("Interrupteur\\.qml.*inutilis", RegexOption.IGNORE_CASE).containsMatchIn(origine),
        )
        assertTrue(
            "ORIGINE.md doit signaler explicitement que coche est inutilisée",
            Regex("`coche`.*inutilis", RegexOption.IGNORE_CASE).containsMatchIn(origine),
        )
    }

    @Test
    fun accessibiliteTalkBackDesQuatreEcrans() {
        val ecrans = listOf("EcranRejoindre.qml", "EcranAccueil.qml", "EcranMessages.qml", "EcranReglages.qml", "EcranLicences.qml")
        ecrans.forEach { nom ->
            val src = sansCommentaires(File(racine, "ecrans/$nom"))
            assertTrue("$nom doit exposer au moins un Accessible.Heading", src.contains("Accessible.Heading"))
        }
        val barre = sansCommentaires(File(racine, "ecrans/BarreBas.qml"))
        assertTrue("BarreBas doit déclarer PageTabList", barre.contains("Accessible.PageTabList"))
        assertTrue("BarreBas doit déclarer PageTab", barre.contains("Accessible.PageTab"))

        val ligne = sansCommentaires(File(racine, "theme/LigneReglage.qml"))
        assertTrue("LigneReglage non ouvrable doit exposer StaticText", ligne.contains("Accessible.StaticText"))
        assertTrue("LigneReglage doit combiner titre et description dans Accessible.name", ligne.contains("titre + \", \" + description"))

        val bandeau = sansCommentaires(File(racine, "theme/Bandeau.qml"))
        assertTrue("Bandeau doit annoncer titre et message dans Accessible.name", bandeau.contains("titre + \". \" + message"))

        val champ = sansCommentaires(File(racine, "theme/ChampTexte.qml"))
        assertTrue("ChampTexte doit exposer l'exemple en Accessible.description", champ.contains("Accessible.description: champ.exemple"))
    }
}
