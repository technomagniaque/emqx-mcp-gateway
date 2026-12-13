package ca.technomagniaque.agentbus.crypto

import android.content.Context
import ca.technomagniaque.agentbus.R
import java.io.File
import java.io.RandomAccessFile
import java.security.cert.X509Certificate
import java.util.Base64

/**
 * Logique pure de l'enrôlement (testable sur la JVM) : format PEM d'une chaîne, lecture du mot de passe.
 */
object EnrolementFormat {

    fun toPem(chain: List<X509Certificate>): String = buildString {
        val enc = Base64.getMimeEncoder(64, "\n".toByteArray())
        for (c in chain) {
            append("-----BEGIN CERTIFICATE-----\n")
            append(enc.encodeToString(c.encoded))
            append("\n-----END CERTIFICATE-----\n")
        }
    }

    /**
     * Mot de passe déposé par `adb exec-in run-as` : UTF-8, fins de ligne finales retirées. Le tableau
     * d'octets est effacé par l'appelant. Refuse un mot de passe vide ou sur plusieurs lignes.
     */
    fun password(bytes: ByteArray): CharArray {
        var end = bytes.size
        while (end > 0 && (bytes[end - 1] == '\n'.code.toByte() || bytes[end - 1] == '\r'.code.toByte())) end--
        require(end > 0) { "mot de passe vide" }
        val chars = Charsets.UTF_8.newDecoder().decode(java.nio.ByteBuffer.wrap(bytes, 0, end))
        val out = CharArray(chars.remaining()).also { chars.get(it) }
        java.util.Arrays.fill(chars.array(), '\u0000')
        require(out.none { it == '\n' || it == '\r' }) { "mot de passe sur plusieurs lignes" }
        return out
    }
}

/**
 * Enrôlement **sans écran** du Pixel, piloté par adb (`am instrument`, voir `androidTest/…/appareil/`)
 * depuis `outils/pixel/pixel-reinstaller.sh` d'apart-lab. Idempotent ; ne supprime **aucune clé**.
 *
 * 1. [preparer] : pour chaque clé ([aliases] : TLS et génération courante de la clé d'ordres) pas encore certifiée par homelab-ca, crée la clé StrongBox
 *    avec le défi du CT 100 (si elle n'existe pas) et écrit sa chaîne d'attestation dans
 *    `<stockage externe de l'app>/attestation/<alias>.pem` (lisible par `adb pull`).
 * 2. Le script fait signer chaque attestation par `homelab-ca sign-attestation` et dépose
 *    `certs/<alias>.crt` par `adb push` ; le mot de passe EMQX est déposé dans le stockage **privé**
 *    (`files/import/emqx-password`, par `run-as`, jamais sur /sdcard).
 * 3. [importer] : associe les certificats aux clés ([CertificateImporter]) et chiffre le mot de passe par
 *    le Keystore ([SecretStore]) ; le fichier en clair est écrasé puis effacé.
 */
class Enrolement(private val context: Context, private val km: KeystoreManager = KeystoreManager()) {

    companion object {
        const val DOSSIER_ATTESTATION = "attestation"
        const val DOSSIER_CERTS = "certs"
        /** Relatif à `filesDir` (stockage privé de l'app ; écrit par `run-as`). */
        const val FICHIER_MOT_DE_PASSE = "import/emqx-password"
    }

    /** Une ligne de compte rendu ; [ok] faux = étape à reprendre ou à signaler à Étienne. */
    data class Ligne(val ok: Boolean, val texte: String) {
        override fun toString() = (if (ok) "OK  " else "KO  ") + texte
    }

    private val externe: File =
        context.getExternalFilesDir(null) ?: throw IllegalStateException("stockage externe de l'app indisponible")

    /** Clés à tenir prêtes : la clé TLS et la génération **courante** de la clé d'ordres. */
    fun aliases(): List<String> = listOf(KeyAliases.TLS, km.ordresAlias())

    private fun certificateImporter() = CertificateImporter(context.resources.openRawResource(R.raw.homelab_ca))

    fun preparer(defi: ByteArray): List<Ligne> {
        require(defi.size >= 16) { "défi trop court" }
        val dir = File(externe, DOSSIER_ATTESTATION).apply { mkdirs() }
        // Les attestations d'un passage précédent sont rangées (jamais effacées).
        val anciennes = File(dir, "anciennes")
        dir.listFiles { f -> f.isFile && f.name.endsWith(".pem") }?.forEach { f ->
            anciennes.mkdirs()
            f.renameTo(File(anciennes, "${f.name}.${System.currentTimeMillis()}"))
        }
        return aliases().map { courant ->
            try {
                var alias = courant
                var rotation = ""
                // Clé d'ordres invalidée par l'ajout d'une empreinte ou d'un visage : nouvelle génération
                // (l'ancienne reste dans le Keystore, inutilisable, jamais effacée).
                if (KeyAliases.isOrdres(alias) && km.exists(alias) && km.estInvalidee(alias)) {
                    alias = km.prochaineGenerationOrdres()
                    rotation = "$courant invalidée (biométrie ajoutée) → nouvelle génération $alias ; "
                }
                when {
                    km.exists(alias) && certificateImporter().isImported(alias) ->
                        Ligne(true, "$alias : déjà certifiée par homelab-ca")
                    else -> {
                        val creee = !km.exists(alias)
                        km.ensureKey(alias, defi)
                        val chain = km.certificateChain(alias)
                        if (chain.size < 2) {
                            Ligne(false, "$alias : clé existante SANS attestation (créée avant l'enrôlement par adb) ; " +
                                "elle ne peut pas être certifiée par attestation : décision d'Étienne requise")
                        } else {
                            File(dir, "$alias.pem").writeText(EnrolementFormat.toPem(chain))
                            Ligne(true, "$rotation$alias : ${if (creee) "clé créée (StrongBox), " else ""}" +
                                "attestation écrite (${chain.size} certificats)")
                        }
                    }
                }
            } catch (e: Exception) {
                Ligne(false, "$courant : ${e.javaClass.simpleName}: ${e.message}")
            }
        }
    }

    fun importer(): List<Ligne> {
        val certs = File(externe, DOSSIER_CERTS)
        // Tous les certificats déposés : clé TLS et toute génération de la clé d'ordres présente.
        val candidats = (listOf(KeyAliases.TLS) + km.ordresPresentes()).distinct()
        val deposes = candidats.filter { File(certs, "$it.crt").isFile }
        val out = (deposes.ifEmpty { aliases() }).map { alias ->
            try {
                val imp = certificateImporter()
                val texte = imp.importFrom(certs, alias)
                Ligne(certificateImporter().isImported(alias), texte)
            } catch (e: Exception) {
                Ligne(false, "$alias : ${e.javaClass.simpleName}: ${e.message}")
            }
        }.toMutableList()
        out += importerMotDePasse()
        return out
    }

    private fun importerMotDePasse(): Ligne {
        val store = SecretStore(context)
        val f = File(context.filesDir, FICHIER_MOT_DE_PASSE)
        if (!f.isFile) {
            return if (store.hasEmqxPassword()) Ligne(true, "mot de passe EMQX : déjà présent (chiffré)")
            else Ligne(false, "mot de passe EMQX : absent")
        }
        val bytes = f.readBytes()
        return try {
            val chars = EnrolementFormat.password(bytes)
            try {
                store.saveEmqxPassword(chars)
            } finally {
                chars.fill('\u0000')
            }
            Ligne(true, "mot de passe EMQX importé et chiffré par le Keystore")
        } catch (e: Exception) {
            Ligne(false, "mot de passe EMQX : ${e.message}")
        } finally {
            bytes.fill(0)
            // Le fichier en clair déposé par le script est écrasé puis effacé (c'est sa seule raison d'être).
            RandomAccessFile(f, "rw").use { raf -> raf.write(ByteArray(raf.length().toInt())); raf.fd.sync() }
            f.delete()
        }
    }

    /** État lisible (sans aucun secret) pour le compte rendu du script. */
    fun etat(): List<Ligne> {
        val imp = certificateImporter()
        val lignes = aliases().map { alias ->
            if (!km.exists(alias)) Ligne(false, "$alias : absente")
            else if (KeyAliases.isOrdres(alias) && km.estInvalidee(alias))
                Ligne(false, "$alias : INVALIDÉE (empreinte ou visage ajouté) : nouvelle génération à créer")
            else {
                val leaf = imp.leafCertificate(alias)
                val certifiee = imp.isImported(alias)
                Ligne(certifiee, "$alias : StrongBox=${km.isStrongBox(alias)}, " +
                    if (certifiee) "certificat homelab-ca valable jusqu'au ${leaf?.notAfter}" else "non certifiée")
            }
        }
        return lignes + Ligne(SecretStore(context).hasEmqxPassword(),
            "mot de passe EMQX : ${if (SecretStore(context).hasEmqxPassword()) "présent (chiffré)" else "absent"}")
    }
}
