package ca.technomagniaque.agentbus.crypto

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/** Dérivation neutre des alias Keystore et CN à partir de l'identité de zone (`telephone-<machine>`). */
class KeyAliasesTest {

    private val id = "telephone-x7k2"

    @Test
    fun cnDesClesParIdentiteDeZone() {
        assertEquals("telephone-x7k2-tls", KeyAliases.tlsAlias(id))
        assertEquals("telephone-x7k2", KeyAliases.commonName(id, KeyAliases.tlsAlias(id)))
        assertEquals("telephone-x7k2-ordres", KeyAliases.commonName(id, KeyAliases.ordresAlias(id, 1)))
    }

    @Test
    fun generationsDeLaCleDOrdres() {
        assertEquals("telephone-x7k2-ordres", KeyAliases.ordresAlias(id, 1))
        assertEquals("telephone-x7k2-ordres-2", KeyAliases.ordresAlias(id, 2))
        assertEquals(1, KeyAliases.generationOrdres(id, "telephone-x7k2-ordres"))
        assertEquals(3, KeyAliases.generationOrdres(id, "telephone-x7k2-ordres-3"))
        assertNull(KeyAliases.generationOrdres(id, "telephone-x7k2-ordres-1"))
        assertNull(KeyAliases.generationOrdres(id, "telephone-x7k2-ordres-x"))
        assertNull(KeyAliases.generationOrdres(id, "telephone-x7k2-tls"))
        assertEquals("telephone-x7k2-ordres", KeyAliases.commonName(id, "telephone-x7k2-ordres-2"))
        assertTrue(KeyAliases.isOrdres(id, "telephone-x7k2-ordres-12"))
    }

    @Test(expected = IllegalArgumentException::class)
    fun aliasInconnuRefuse() {
        KeyAliases.commonName(id, "autre")
    }
}
