package ca.technomagniaque.agentbus.crypto

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

/** Dérivation neutre des alias Keystore et CN distincts (`<id>` vs `telephone-<id>`, A24). */
class KeyAliasesTest {

    private val id = "x7k2"

    @Test
    fun cnEtMachineSontDistinctsPourBaseEtRemplacant() {
        assertEquals("telephone-x7k2", KeyAliases.cnTls(id))
        assertEquals("telephone-x7k2-ordres", KeyAliases.cnOrdres(id))
        assertEquals("telephone-x7k2-tls", KeyAliases.tlsAlias(id))
        assertEquals("telephone-x7k2", KeyAliases.commonName(id, KeyAliases.tlsAlias(id)))
        assertEquals("telephone-x7k2-ordres", KeyAliases.commonName(id, KeyAliases.ordresAlias(id, 1)))

        assertEquals("telephone-mobile-g.r2", KeyAliases.cnTls("mobile-g.r2"))
        assertEquals("telephone-mobile-g.r2-ordres", KeyAliases.cnOrdres("mobile-g.r2"))
        assertEquals("telephone-mobile-g.r2-tls", KeyAliases.tlsAlias("mobile-g.r2"))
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

    @Test
    fun aliasOuSuffixesRemplacementInvalidesRefuses() {
        assertThrows(IllegalArgumentException::class.java) { KeyAliases.commonName(id, "autre") }
        for (invalide in listOf("mobile-g.r0", "mobile-g.r1", "mobile-g.r02", "mobile-g.r10000", "mobile-g.r2.r3")) {
            assertThrows("fin .r invalide '$invalide' devait être refusée", IllegalArgumentException::class.java) {
                KeyAliases.cnTls(invalide)
            }
        }
    }
}
