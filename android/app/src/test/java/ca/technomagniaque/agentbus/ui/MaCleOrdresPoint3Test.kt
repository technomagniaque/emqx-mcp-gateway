package ca.technomagniaque.agentbus.ui

import android.content.Context
import android.graphics.Typeface
import android.view.View
import android.widget.Button
import android.widget.TextView
import androidx.test.core.app.ApplicationProvider
import androidx.work.testing.WorkManagerTestInitHelper
import ca.technomagniaque.agentbus.crypto.CertificateChainValidator
import ca.technomagniaque.agentbus.federation.AccesPasserelle
import ca.technomagniaque.agentbus.federation.ConfianceLocale
import ca.technomagniaque.agentbus.federation.MaZone
import ca.technomagniaque.agentbus.federation.MaZoneStore
import ca.technomagniaque.agentbus.federation.NiveauCriticite
import ca.technomagniaque.agentbus.federation.RattachementGroupe
import ca.technomagniaque.agentbus.federation.TypeControleur
import ca.technomagniaque.agentbus.tls.TestPki
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.Robolectric
import org.robolectric.RobolectricTestRunner
import org.robolectric.Shadows
import org.robolectric.annotation.Config
import java.security.MessageDigest

/**
 * Essai Point 3 : écran « Ma clé d'ordres » affichant les 24 premiers chiffres hexadécimaux du SHA-256
 * de la clé publique d'ordres (DER SPKI) par groupes de 4, en gros caractères, lisible par TalkBack.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35])
class MaCleOrdresPoint3Test {

    @Before
    fun init() {
        WorkManagerTestInitHelper.initializeTestWorkManager(ApplicationProvider.getApplicationContext())
        ca.technomagniaque.agentbus.mqtt.BusService.preparerSessionPourTest(null)
        ca.technomagniaque.agentbus.mqtt.BusService.reinitialiserEtat()
    }

    @After
    fun nettoyer() {
        MaCleOrdresActivityDeTest.clePubliqueInjectee = null
        ca.technomagniaque.agentbus.mqtt.BusService.preparerSessionPourTest(null)
        ca.technomagniaque.agentbus.mqtt.BusService.reinitialiserEtat()
    }

    private class MaCleOrdresActivityDeTest : MaCleOrdresActivity() {
        override fun chargerClePubliqueOrdres(alias: String): java.security.PublicKey? = clePubliqueInjectee

        companion object {
            var clePubliqueInjectee: java.security.PublicKey? = null
        }
    }

    private fun creerZone(): MaZone {
        val caApp = TestPki("CA App", "organisation-a")
        val caHl = TestPki("CA HL", "organisation-a")
        return MaZone(
            zoneId = "zone-a",
            nomZone = "Zone A",
            organisationId = "organisation-a",
            nomOrganisation = "Org A",
            caPem = CertificateChainValidator.toPem(listOf(caApp.caCert)),
            caSha256 = CertificateChainValidator.sha256Certificat(caApp.caCert),
            identiteMachine = "mob-1",
            serveurInscriptionUrl = "https://join.exemple.org:8443",
            groupe = RattachementGroupe("principal", TypeControleur.PRINCIPAL, "claude@serveur-a"),
            criticite = NiveauCriticite.STANDARD,
            acces = listOf(AccesPasserelle("gw.exemple.org", 8883)),
            inscritLe = "2026-12-28T00:00:00Z",
            confianceJson = TestPki.confianceJsonPourTest(
                organisation = "organisation-a",
                zone = "zone-a",
                controleur = "claude@serveur-a",
                criticite = "standard",
                caAppareils = caApp.caCert,
                caHorsLigne = caHl.caCert,
            ),
        )
    }

    @Test
    fun mainActivityOuvreEcranMaCleOrdresAvecEmpreinte24HexGrosCaracteresEtTalkBack() {
        val ctx = ApplicationProvider.getApplicationContext<Context>()
        val store = MaZoneStore(ctx)
        store.enregistrerNouvelleZone(creerZone())
        try {
            val main = Robolectric.buildActivity(MainActivity::class.java).create().start().resume().get()
            val boutons = mutableListOf<Button>()
            fun chercherBoutons(v: View) {
                if (v is Button) boutons += v
                if (v is android.view.ViewGroup) {
                    for (i in 0 until v.childCount) chercherBoutons(v.getChildAt(i))
                }
            }
            chercherBoutons(main.window.decorView)
            val btn = boutons.firstOrNull { it.text.toString().contains("Ma clé d'ordres", ignoreCase = true) }
            assertNotNull("MainActivity doit exposer le bouton « Ma clé d'ordres »", btn)

            val kp = TestPki.ecKeyPair()
            val hex24 = MessageDigest.getInstance("SHA-256").digest(kp.public.encoded)
                .joinToString("") { "%02x".format(it) }.take(24)
            val attenduGroupes = hex24.chunked(4).joinToString(" ")
            assertEquals(attenduGroupes, MaCleOrdresActivity.empreinteVocale(kp.public))
            assertEquals(attenduGroupes, ConfianceLocale.empreinteCourte(ConfianceLocale.empreinteCleSpki(kp.public)))

            btn!!.performClick()
            val next = Shadows.shadowOf(main).nextStartedActivity
            assertNotNull("le bouton doit ouvrir l'écran Ma clé d'ordres", next)
            assertEquals(MaCleOrdresActivity::class.java.name, next.component?.className)

            MaCleOrdresActivityDeTest.clePubliqueInjectee = kp.public
            val intentTest = android.content.Intent(next).setClass(main, MaCleOrdresActivityDeTest::class.java)
            val cleActivity = Robolectric.buildActivity(MaCleOrdresActivityDeTest::class.java, intentTest).create().start().resume().get()
            assertEquals("Ma clé d'ordres", cleActivity.title.toString())

            val tvs = mutableListOf<TextView>()
            fun chercherTextViews(v: View) {
                if (v is TextView) tvs += v
                if (v is android.view.ViewGroup) {
                    for (i in 0 until v.childCount) chercherTextViews(v.getChildAt(i))
                }
            }
            chercherTextViews(cleActivity.window.decorView)

            val empView = tvs.firstOrNull { it.text.toString() == attenduGroupes }
            assertNotNull("l'écran doit afficher les 24 hex par groupes de 4 ($attenduGroupes)", empView)
            assertEquals(Typeface.MONOSPACE, empView!!.typeface)
            assertTrue("gros caractères attendus (>= 24px/sp)", empView.textSize >= 24f)
            assertEquals(View.IMPORTANT_FOR_ACCESSIBILITY_YES, empView.importantForAccessibility)
            val cd = empView.contentDescription?.toString().orEmpty()
            assertTrue("TalkBack doit épeler chaque caractère ($cd)", cd.contains(hex24.take(4).toCharArray().joinToString(", ")))
            assertTrue(
                "l'écran doit afficher le statut de la clé d'ordres",
                tvs.any { it.text.toString().contains("pas encore essayée", ignoreCase = true) },
            )
        } finally {
            store.quitterZone(true, {})
        }
    }
}
