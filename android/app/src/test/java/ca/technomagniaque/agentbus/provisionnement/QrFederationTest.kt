package ca.technomagniaque.agentbus.provisionnement

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.time.Instant

class QrFederationTest {

    private val caHex = "0123456789abcdef".repeat(4)

    @Test
    fun qrV1AccepteChampsOptionnelsZoneEtOrganisationEtResteRetrocompatible() {
        val sansZone = QrInscription.parse(
            """{"v":1,"service":"https://inscription.example:8443","ca_sha256":"$caHex","code":"CodeInscription_123456","expire":"2026-12-30T00:00:00Z"}"""
        )
        assertNull(sansZone.zoneId)
        assertNull(sansZone.organisationId)

        val avecZone = QrInscription.parse(
            """{"v":1,"service":"https://[2001:db8::42]:8443","ca_sha256":"$caHex","code":"CodeInscription_123456","expire":"2026-12-30T00:00:00Z","zone":"zone-exemple","organisation":"org-ami"}"""
        )
        assertEquals("zone-exemple", avecZone.zoneId)
        assertEquals("org-ami", avecZone.organisationId)
        assertEquals(Instant.parse("2026-12-30T00:00:00Z"), avecZone.expire)
        assertTrue(avecZone.toString().contains("zone=zone-exemple"))
        assertTrue(avecZone.toString().contains("***REMOVED***"))

        val relu = QrInscription.parse(avecZone.toJson())
        assertEquals(avecZone, relu)
    }

    @Test(expected = IllegalArgumentException::class)
    fun qrV1RefuseZoneMalformee() {
        QrInscription.parse(
            """{"v":1,"service":"https://inscription.example:8443","ca_sha256":"$caHex","code":"CodeInscription_123456","expire":"2026-12-30T00:00:00Z","zone":"../zone-interdite"}"""
        )
    }
}
