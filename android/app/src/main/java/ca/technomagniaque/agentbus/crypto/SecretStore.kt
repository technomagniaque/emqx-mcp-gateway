package ca.technomagniaque.agentbus.crypto

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.security.keystore.StrongBoxUnavailableException
import android.util.Base64
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * Chiffrement AES-256-GCM d'un petit secret (mot de passe EMQX). Logique pure : la clé est fournie
 * par [keyProvider] (Keystore sur le téléphone, clé logicielle dans les tests JVM).
 *
 * Format : `v1:<IV base64>:<chiffré+étiquette base64>` ; les données associées lient le chiffré
 * à son nom (un chiffré ne peut pas être déplacé vers un autre nom).
 */
class SecretCipher(private val keyProvider: () -> SecretKey, private val b64: Base64Codec = Base64Codec.Jvm) {

    interface Base64Codec {
        fun encode(b: ByteArray): String
        fun decode(s: String): ByteArray

        object Jvm : Base64Codec {
            override fun encode(b: ByteArray): String = java.util.Base64.getEncoder().encodeToString(b)
            override fun decode(s: String): ByteArray = java.util.Base64.getDecoder().decode(s)
        }
    }

    companion object {
        private const val TRANSFORMATION = "AES/GCM/NoPadding"
        private const val TAG_BITS = 128
        private const val VERSION = "v1"
    }

    fun encrypt(name: String, secret: CharArray): String {
        val cipher = Cipher.getInstance(TRANSFORMATION)
        cipher.init(Cipher.ENCRYPT_MODE, keyProvider())   // IV aléatoire tiré par le fournisseur
        cipher.updateAAD(name.toByteArray(Charsets.UTF_8))
        val plain = String(secret).toByteArray(Charsets.UTF_8)
        try {
            val out = cipher.doFinal(plain)
            return "$VERSION:${b64.encode(cipher.iv)}:${b64.encode(out)}"
        } finally {
            plain.fill(0)
        }
    }

    fun decrypt(name: String, stored: String): CharArray {
        val parts = stored.split(':')
        require(parts.size == 3 && parts[0] == VERSION) { "format de secret inconnu" }
        val cipher = Cipher.getInstance(TRANSFORMATION)
        cipher.init(Cipher.DECRYPT_MODE, keyProvider(), GCMParameterSpec(TAG_BITS, b64.decode(parts[1])))
        cipher.updateAAD(name.toByteArray(Charsets.UTF_8))
        val plain = cipher.doFinal(b64.decode(parts[2]))
        try {
            return String(plain, Charsets.UTF_8).toCharArray()
        } finally {
            plain.fill(0)
        }
    }
}

/**
 * Mot de passe du compte EMQX `agent-pixel11pro`, saisi par Étienne dans l'application, stocké
 * **chiffré** dans les préférences privées par la clé AES `agentbus-secrets` du Keystore
 * (StrongBox si disponible, non exportable). Jamais en clair sur le disque ni dans Git.
 */
class SecretStore(context: Context) {

    companion object {
        const val KEY_ALIAS = "agentbus-secrets"
        const val EMQX_PASSWORD = "emqx-password"
        private const val PREFS = "agentbus-secrets"
    }

    private val prefs = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
    private val cipher = SecretCipher(::secretKey, object : SecretCipher.Base64Codec {
        override fun encode(b: ByteArray): String = Base64.encodeToString(b, Base64.NO_WRAP)
        override fun decode(s: String): ByteArray = Base64.decode(s, Base64.NO_WRAP)
    })

    fun hasEmqxPassword(): Boolean = prefs.contains(EMQX_PASSWORD)

    fun saveEmqxPassword(password: CharArray) {
        // commit() (synchrone) : l'enrôlement par adb tourne dans une instrumentation dont le processus
        // est arrêté juste après ; apply() pourrait perdre l'écriture.
        check(prefs.edit().putString(EMQX_PASSWORD, cipher.encrypt(EMQX_PASSWORD, password)).commit()) {
            "écriture du mot de passe chiffré impossible"
        }
    }

    fun emqxPassword(): CharArray? = prefs.getString(EMQX_PASSWORD, null)?.let { cipher.decrypt(EMQX_PASSWORD, it) }

    private fun secretKey(): SecretKey {
        val ks = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        (ks.getKey(KEY_ALIAS, null) as? SecretKey)?.let { return it }
        fun spec(strongBox: Boolean) = KeyGenParameterSpec.Builder(
            KEY_ALIAS, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT
        )
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256)
            .setIsStrongBoxBacked(strongBox)
            .build()
        val gen = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore")
        return try {
            gen.init(spec(true)); gen.generateKey()
        } catch (e: StrongBoxUnavailableException) {
            // AES-256 hors StrongBox reste dans le TEE (matériel) ; le mot de passe n'est pas une clé d'identité.
            gen.init(spec(false)); gen.generateKey()
        }
    }
}
