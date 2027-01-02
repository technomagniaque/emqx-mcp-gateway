package ca.technomagniaque.agentbus.ui

import android.widget.TextView
import androidx.work.testing.WorkManagerTestInitHelper
import ca.technomagniaque.agentbus.bus.BusMessage
import ca.technomagniaque.agentbus.mqtt.BusState
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.Robolectric
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.Config
import java.util.TimeZone

/**
 * A131 : les heures de la boîte de réception doivent s'afficher à l'heure locale du téléphone
 * et non en UTC brut (`...Z`).
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35])
class BoiteReceptionHeureLocaleA131Test {

    @Before
    fun initWorkManager() {
        WorkManagerTestInitHelper.initializeTestWorkManager(RuntimeEnvironment.getApplication())
    }

    private fun message(id: String, receivedAt: String, texte: String = "bonjour") = BusMessage(
        id = id,
        from = "agent@zone-a",
        to = "agent@mob-1",
        text = texte,
        thread = null,
        replyTo = null,
        data = null,
        sentAt = receivedAt,
        senderAccount = "agent-zone-a",
        receivedAt = receivedAt,
    )

    private fun rendreBoite(messages: List<BusMessage>, fuseauId: String): String {
        val precedent = TimeZone.getDefault()
        TimeZone.setDefault(TimeZone.getTimeZone(fuseauId))
        val controller = Robolectric.buildActivity(MainActivity::class.java).create()
        try {
            val activity = controller.get()
            val renderMethod = MainActivity::class.java.getDeclaredMethod("render", BusState::class.java)
            renderMethod.isAccessible = true
            renderMethod.invoke(activity, BusState(connection = "connecté", inbox = messages))
            val inboxField = MainActivity::class.java.getDeclaredField("inbox")
            inboxField.isAccessible = true
            return (inboxField.get(activity) as TextView).text.toString()
        } finally {
            controller.destroy()
            TimeZone.setDefault(precedent)
        }
    }

    @Test
    fun boiteAfficheHeureLocaleHiverEtEteSansUtc() {
        val texte = rendreBoite(
            messages = listOf(
                message("m1", "2026-12-30T22:13:04Z", "hiver"),
                message("m2", "2026-06-15T18:30:00+00:00", "ete"),
                message("m3", "2026-12-31T02:30:00Z", "passage-minuit"),
            ),
            fuseauId = "America/Toronto",
        )
        assertTrue("heure d'hiver attendue (17:13:04) dans :\n$texte", texte.contains("2026-12-30 17:13:04"))
        assertTrue("heure d'été attendue (14:30:00) dans :\n$texte", texte.contains("2026-06-15 14:30:00"))
        assertTrue("date locale de la veille attendue (2026-12-30 21:30:00) dans :\n$texte", texte.contains("2026-12-30 21:30:00"))
        assertFalse("aucun horodatage UTC brut avec Z ne doit être affiché dans :\n$texte", texte.contains("2026-12-30T22:13:04Z"))
        assertFalse("aucun horodatage UTC brut avec +00:00 ne doit être affiché dans :\n$texte", texte.contains("2026-06-15T18:30:00+00:00"))
    }

    @Test
    fun boiteSuitFuseauPositifEtRepliSurDateInvalide() {
        val texte = rendreBoite(
            messages = listOf(
                message("m1", "2026-12-30T22:13:04Z", "tokyo"),
                message("m2", "date-invalide", "malforme"),
            ),
            fuseauId = "Asia/Tokyo",
        )
        assertTrue("heure locale Asia/Tokyo (lendemain 07:13:04) attendue dans :\n$texte", texte.contains("2026-12-31 07:13:04"))
        assertTrue("date malformée conservée en repli sans plantage dans :\n$texte", texte.contains("date-invalide"))
    }

    @Test
    fun formaterHeureReceptionLocaleGereChangementsHeure() {
        val toronto = java.time.ZoneId.of("America/Toronto")
        // Passage à l'heure d'hiver : 05:59Z -> 01:59 EDT, 06:01Z -> 01:01 EST
        org.junit.Assert.assertEquals("2026-11-01 01:59:00", MainActivity.formaterHeureReceptionLocale("2026-11-01T05:59:00Z", toronto))
        org.junit.Assert.assertEquals("2026-11-01 01:01:00", MainActivity.formaterHeureReceptionLocale("2026-11-01T06:01:00Z", toronto))
        // Passage à l'heure d'été : 06:59Z -> 01:59 EST, 07:01Z -> 03:01 EDT
        org.junit.Assert.assertEquals("2026-03-08 01:59:00", MainActivity.formaterHeureReceptionLocale("2026-03-08T06:59:00Z", toronto))
        org.junit.Assert.assertEquals("2026-03-08 03:01:00", MainActivity.formaterHeureReceptionLocale("2026-03-08T07:01:00Z", toronto))
    }
}
