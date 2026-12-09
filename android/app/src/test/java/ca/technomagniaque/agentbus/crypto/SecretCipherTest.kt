package ca.technomagniaque.agentbus.crypto

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.fail
import org.junit.Test
import javax.crypto.AEADBadTagException
import javax.crypto.KeyGenerator

class SecretCipherTest {
    private val key = KeyGenerator.getInstance("AES").apply { init(256) }.generateKey()
    private val cipher = SecretCipher({ key })

    @Test
    fun allerRetour() {
        val stored = cipher.encrypt("emqx-password", "s3cret-é".toCharArray())
        assertFalse(stored.contains("s3cret"))
        assertArrayEquals("s3cret-é".toCharArray(), cipher.decrypt("emqx-password", stored))
    }

    @Test
    fun ivAleatoire() {
        assertNotEquals(cipher.encrypt("n", "x".toCharArray()), cipher.encrypt("n", "x".toCharArray()))
    }

    @Test
    fun liéAuNom() {
        val stored = cipher.encrypt("emqx-password", "x".toCharArray())
        try { cipher.decrypt("autre", stored); fail() } catch (_: AEADBadTagException) {}
    }

    @Test
    fun refuseUnChiffréModifié() {
        val stored = cipher.encrypt("n", "abcdef".toCharArray())
        val parts = stored.split(':')
        val bytes = java.util.Base64.getDecoder().decode(parts[2]).also { it[0] = (it[0].toInt() xor 1).toByte() }
        val bad = "${parts[0]}:${parts[1]}:${java.util.Base64.getEncoder().encodeToString(bytes)}"
        try { cipher.decrypt("n", bad); fail() } catch (_: AEADBadTagException) {}
    }

    @Test(expected = IllegalArgumentException::class)
    fun refuseUnFormatInconnu() { cipher.decrypt("n", "v0:a:b") }
}
