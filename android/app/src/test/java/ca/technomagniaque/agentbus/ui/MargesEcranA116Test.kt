package ca.technomagniaque.agentbus.ui

import android.view.TextureView
import android.view.View
import android.view.ViewGroup
import android.widget.Button
import android.widget.EditText
import android.widget.FrameLayout
import android.widget.ScrollView
import android.widget.TextView
import androidx.core.graphics.Insets
import androidx.core.view.ViewCompat
import androidx.core.view.WindowInsetsCompat
import androidx.work.testing.WorkManagerTestInitHelper
import ca.technomagniaque.agentbus.crypto.CertificateChainValidator
import ca.technomagniaque.agentbus.federation.AccesPasserelle
import ca.technomagniaque.agentbus.federation.MaZone
import ca.technomagniaque.agentbus.federation.MaZoneStore
import ca.technomagniaque.agentbus.federation.NiveauCriticite
import ca.technomagniaque.agentbus.federation.RattachementGroupe
import ca.technomagniaque.agentbus.federation.TypeControleur
import ca.technomagniaque.agentbus.mqtt.BusService
import ca.technomagniaque.agentbus.tls.TestPki
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.Robolectric
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.Config

/**
 * A116 : les marges des barres système, de l'encoche et du clavier (IME) doivent être
 * prises en compte dans les trois écrans pour que les champs et boutons restent visibles.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35])
class MargesEcranA116Test {

    @Before
    fun init() {
        WorkManagerTestInitHelper.initializeTestWorkManager(RuntimeEnvironment.getApplication())
        BusService.preparerSessionPourTest(null)
    }

    @After
    fun tearDown() {
        val ctx = RuntimeEnvironment.getApplication()
        BusService.preparerSessionPourTest(null)
        runCatching { MaZoneStore(ctx).quitterZone(true, {}) }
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
            identiteMachine = "mob-a116",
            serveurInscriptionUrl = "https://join.exemple.org:8443",
            groupe = RattachementGroupe("principal", TypeControleur.PRINCIPAL, "claude@serveur-a"),
            criticite = NiveauCriticite.STANDARD,
            acces = listOf(AccesPasserelle("127.0.0.1", 8883)),
            inscritLe = "2026-12-30T10:00:00Z",
            confianceJson = TestPki.confianceJsonPourTest("organisation-a", "zone-a", "claude@serveur-a", "standard", caApp.caCert, caHl.caCert),
        )
    }

    private fun mesurerEtDisposer(v: View, largeur: Int = 1080, hauteur: Int = 2400) {
        v.measure(
            View.MeasureSpec.makeMeasureSpec(largeur, View.MeasureSpec.EXACTLY),
            View.MeasureSpec.makeMeasureSpec(hauteur, View.MeasureSpec.EXACTLY),
        )
        v.layout(0, 0, largeur, hauteur)
    }

    private fun trouverBouton(root: View, texte: String): Button? {
        if (root is Button && root.text.toString().contains(texte, ignoreCase = true)) return root
        if (root is ViewGroup) {
            for (i in 0 until root.childCount) {
                trouverBouton(root.getChildAt(i), texte)?.let { return it }
            }
        }
        return null
    }

    private fun insetsSimules(haut: Int, basBarres: Int, gauche: Int, droite: Int, clavier: Int): WindowInsetsCompat =
        WindowInsetsCompat.Builder()
            .setInsets(WindowInsetsCompat.Type.systemBars(), Insets.of(gauche, haut, droite, basBarres))
            .setInsets(WindowInsetsCompat.Type.ime(), Insets.of(0, 0, 0, clavier))
            .build()

    private fun positionDansFenetre(enfant: View, ancetre: View): IntArray {
        var top = 0
        var cur: View? = enfant
        while (cur != null && cur !== ancetre) {
            top += cur.top
            cur = cur.parent as? View
        }
        top -= ancetre.scrollY
        return intArrayOf(top, top + enfant.height)
    }

    @Test
    fun mainActivity_respecteBarresEtClavier_champEtBoutonSignatureDansZoneVisible() {
        val ctx = RuntimeEnvironment.getApplication()
        MaZoneStore(ctx).enregistrerNouvelleZone(creerZone())

        val controller = Robolectric.buildActivity(MainActivity::class.java).create().start().resume()
        val activity = controller.get()
        try {
            val contentRoot = activity.findViewById<ViewGroup>(android.R.id.content)
            val scroll = contentRoot.getChildAt(0) as ScrollView
            val insets = insetsSimules(haut = 96, basBarres = 64, gauche = 14, droite = 18, clavier = 720)
            ViewCompat.dispatchApplyWindowInsets(scroll, insets)
            mesurerEtDisposer(scroll, 1080, 2400)

            assertTrue("A116 : marge haute attendue >= 96, reçu ${scroll.paddingTop}", scroll.paddingTop >= 96)
            assertTrue("A116 : marge basse avec clavier attendue >= 720, reçu ${scroll.paddingBottom}", scroll.paddingBottom >= 720)
            assertTrue("A116 : marge gauche attendue >= 14, reçu ${scroll.paddingLeft}", scroll.paddingLeft >= 14)
            assertTrue("A116 : marge droite attendue >= 18, reçu ${scroll.paddingRight}", scroll.paddingRight >= 18)

            val orderText = MainActivity::class.java.getDeclaredField("orderText").apply { isAccessible = true }.get(activity) as EditText
            val btnSigner = trouverBouton(scroll, "Signer (empreinte)")!!

            // Défile jusqu'au bouton de signature : il doit tenir entièrement dans la zone visible (au-dessus du clavier).
            val zoneVisibleHaut = scroll.paddingTop
            val zoneVisibleBas = scroll.height - scroll.paddingBottom
            val cibleScroll = (btnSigner.bottom + (btnSigner.parent as View).top - (zoneVisibleBas - zoneVisibleHaut)).coerceAtLeast(0)
            scroll.scrollTo(0, cibleScroll)

            val (topBtn, basBtn) = positionDansFenetre(btnSigner, scroll)
            assertTrue(
                "A116 : le bouton Signer ($topBtn..$basBtn) doit rester au-dessus du clavier ($zoneVisibleBas)",
                basBtn <= zoneVisibleBas && topBtn >= zoneVisibleHaut,
            )

            // Idem pour le champ de texte de l'ordre.
            val (topTxt, basTxt) = positionDansFenetre(orderText, scroll)
            assertTrue(
                "A116 : le champ d'ordre ($topTxt..$basTxt) doit rester dans la zone visible ($zoneVisibleHaut..$zoneVisibleBas)",
                basTxt <= zoneVisibleBas && topTxt >= zoneVisibleHaut,
            )
        } finally {
            controller.destroy()
        }
    }

    @Test
    fun maCleOrdresActivity_respecteBarresEtClavier() {
        val controller = Robolectric.buildActivity(MaCleOrdresActivity::class.java).create().start().resume()
        val activity = controller.get()
        try {
            val contentRoot = activity.findViewById<ViewGroup>(android.R.id.content)
            val scroll = contentRoot.getChildAt(0) as ScrollView
            val insets = insetsSimules(haut = 88, basBarres = 56, gauche = 12, droite = 16, clavier = 480)
            ViewCompat.dispatchApplyWindowInsets(scroll, insets)
            mesurerEtDisposer(scroll, 1080, 2400)

            assertTrue("A116 MaCleOrdres : marge haute >= 88, reçu ${scroll.paddingTop}", scroll.paddingTop >= 88)
            assertTrue("A116 MaCleOrdres : marge basse >= 480, reçu ${scroll.paddingBottom}", scroll.paddingBottom >= 480)
            assertTrue("A116 MaCleOrdres : marge gauche >= 12, reçu ${scroll.paddingLeft}", scroll.paddingLeft >= 12)
            assertTrue("A116 MaCleOrdres : marge droite >= 16, reçu ${scroll.paddingRight}", scroll.paddingRight >= 16)
        } finally {
            controller.destroy()
        }
    }

    @Test
    fun qrScannerActivity_respecteBarresEnGardantApercuPleinEcran() {
        val controller = Robolectric.buildActivity(QrScannerActivity::class.java).create()
        val activity = controller.get()
        try {
            val contentRoot = activity.findViewById<ViewGroup>(android.R.id.content)
            val root = contentRoot.getChildAt(0) as FrameLayout
            val insets = insetsSimules(haut = 100, basBarres = 72, gauche = 20, droite = 24, clavier = 0)
            ViewCompat.dispatchApplyWindowInsets(root, insets)
            mesurerEtDisposer(root, 1080, 2400)

            val preview = root.getChildAt(0) as TextureView
            val info = root.getChildAt(1) as TextView
            val annuler = root.getChildAt(2) as Button

            // L'aperçu caméra reste bord à bord.
            assertEquals(0, preview.top)
            assertEquals(2400, preview.bottom)

            // Le bandeau d'information reste sous la barre d'état.
            assertTrue("A116 QR : info.paddingTop >= 100, reçu ${info.paddingTop}", info.paddingTop >= 100)
            assertTrue("A116 QR : info.paddingLeft >= 20, reçu ${info.paddingLeft}", info.paddingLeft >= 20)
            assertTrue("A116 QR : info.paddingRight >= 24, reçu ${info.paddingRight}", info.paddingRight >= 24)

            // Le bouton Annuler reste au-dessus de la barre de navigation.
            assertTrue(
                "A116 QR : annuler.bottom (${annuler.bottom}) doit rester <= ${2400 - 72}",
                annuler.bottom <= 2400 - 72,
            )
        } finally {
            controller.destroy()
        }
    }
}
