package ca.technomagniaque.agentbus.crypto

import java.io.File
import java.io.InputStream
import java.security.KeyStore
import java.security.PrivateKey
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate

/**
 * Associe les certificats signés par le CT 100 aux clés existantes du Keystore, **sans les exporter**.
 *
 * Antigravity dépose `<alias>.crt` par `adb push` dans `<dossier externe de l'app>/certs/`. L'import
 * vérifie le certificat ([CertificateChainValidator]) puis remplace la chaîne auto-signée de la clé par
 * `[certificat, homelab-ca]` avec `setKeyEntry(alias, cléPrivéeDuKeystore, null, chaîne)` : le Keystore
 * ne met à jour que la chaîne, la clé privée reste dans StrongBox. Le `.crt` déposé est ensuite déplacé
 * dans `certs/importes/` (rien n'est supprimé).
 */
class CertificateImporter(private val caCertificate: InputStream) {

    private val keyStore: KeyStore = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
    private val ca: X509Certificate by lazy {
        caCertificate.use { CertificateFactory.getInstance("X.509").generateCertificate(it) as X509Certificate }
    }

    /** Vrai si la chaîne de [alias] est déjà celle de `homelab-ca` (certificat importé). */
    fun isImported(alias: String): Boolean {
        val chain = keyStore.getCertificateChain(alias) ?: return false
        return chain.size >= 2 && (chain[0] as X509Certificate).issuerX500Principal == ca.subjectX500Principal
    }

    fun leafCertificate(alias: String): X509Certificate? =
        keyStore.getCertificateChain(alias)?.firstOrNull() as? X509Certificate

    /** Importe `<dir>/<alias>.crt` s'il existe ; renvoie un compte rendu lisible. */
    fun importFrom(dir: File, alias: String): String {
        val file = File(dir, "$alias.crt")
        if (!file.isFile) {
            return if (isImported(alias)) "$alias : certificat déjà importé" else "$alias : aucun fichier ${file.name}"
        }
        val key = keyStore.getKey(alias, null) as? PrivateKey
            ?: return "$alias : clé absente du Keystore, import refusé"
        val publicKey = keyStore.getCertificate(alias)?.publicKey
            ?: return "$alias : clé publique introuvable, import refusé"
        val leaf = CertificateChainValidator.parsePem(file.readBytes())
        val chain = CertificateChainValidator.validate(alias, leaf, ca, publicKey, commonName = KeyAliases.commonName(alias))
        keyStore.setKeyEntry(alias, key, null, chain)
        val done = File(dir, "importes").apply { mkdirs() }
        file.renameTo(File(done, "${file.name}.${System.currentTimeMillis()}"))
        return "$alias : certificat importé (série ${leaf.serialNumber.toString(16)}, " +
            "valide jusqu'au ${leaf.notAfter})"
    }
}
