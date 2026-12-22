package ca.technomagniaque.agentbus.verification

import ca.technomagniaque.agentbus.build.ControleProduitNeutre
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import java.io.FileOutputStream
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream

class ControleProduitNeutreTest {

    private fun creerZip(entrees: Map<String, ByteArray>): File {
        val f = File.createTempFile("produit-neutre-test-", ".zip")
        f.deleteOnExit()
        ZipOutputStream(FileOutputStream(f)).use { zos ->
            for ((nom, octets) in entrees) {
                zos.putNextEntry(ZipEntry(nom))
                zos.write(octets)
                zos.closeEntry()
            }
        }
        return f
    }

    @Test
    fun detecteMotAccentueEnUtf8SansTenirCompteDesMajuscules() {
        val zip = creerZip(
            mapOf(
                "classes.dex" to "prefixe \u00e9l\u00e8ve suffixe".toByteArray(Charsets.UTF_8),
                "assets/info.txt" to "AUTRE \u00c9L\u00c8VE FIN".toByteArray(Charsets.UTF_8),
            )
        )
        val trouves = ControleProduitNeutre.verifierArchive(zip, listOf("élève"))
        assertTrue("A22 : mot accentué en UTF-8 doit être détecté dans classes.dex, reçu : $trouves", trouves.containsKey("classes.dex"))
        assertTrue("A22 : mot accentué en majuscules UTF-8 doit être détecté, reçu : $trouves", trouves.containsKey("assets/info.txt"))
    }

    @Test
    fun detecteTexteUtf16LeEtBeMemeDecaleDUnOctet() {
        val decaleLe = byteArrayOf(0x5a) + "serveur.example".toByteArray(Charsets.UTF_16LE)
        val decaleBe = byteArrayOf(0x5a) + "ÉLÈVE".toByteArray(Charsets.UTF_16BE)
        val zip = creerZip(
            mapOf(
                "res/raw/le.bin" to decaleLe,
                "res/raw/be.bin" to decaleBe,
            )
        )
        val trouves = ControleProduitNeutre.verifierArchive(zip, listOf("serveur.example", "élève"))
        assertTrue("A22 : UTF-16LE décalé d'un octet doit être détecté, reçu : $trouves", trouves.containsKey("res/raw/le.bin"))
        assertTrue("A22 : UTF-16BE décalé d'un octet (insensible casse) doit être détecté, reçu : $trouves", trouves.containsKey("res/raw/be.bin"))
    }

    @Test
    fun archiveProprePasseControleEtFichierAbsentEchoueUniquementEnPublicationSignee() {
        val zipPropre = creerZip(mapOf("classes.dex" to "contenu neutre produit".toByteArray(Charsets.UTF_8)))
        val motsFile = File.createTempFile("mots-neutre-", ".txt").apply {
            deleteOnExit()
            writeText("# commentaire\nélève\nexemple-interdit\n", Charsets.UTF_8)
        }
        assertTrue(
            ControleProduitNeutre.verifierOuAvertir(
                zipPropre, "AAB release", motsFile.absolutePath, estConstructionPublicationSignee = true, logAvertissement = {},
            )
        )

        // Sans fichier : avertissement « contrôle non exécuté » en dev/non-signé
        val avis = mutableListOf<String>()
        val execute = ControleProduitNeutre.verifierOuAvertir(
            zipPropre, "APK debug", null, estConstructionPublicationSignee = false, logAvertissement = { avis += it },
        )
        assertFalse(execute)
        assertEquals(1, avis.size)
        assertTrue(avis[0].contains("contrôle du produit neutre non exécuté"))

        // Sans fichier en publication signée : échec obligatoire
        assertThrows(IllegalStateException::class.java) {
            ControleProduitNeutre.verifierOuAvertir(
                zipPropre, "AAB release", null, estConstructionPublicationSignee = true, logAvertissement = {},
            )
        }
    }
}
