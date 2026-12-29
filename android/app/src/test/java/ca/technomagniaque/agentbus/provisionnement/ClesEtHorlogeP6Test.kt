package ca.technomagniaque.agentbus.provisionnement

import android.content.Context
import android.view.View
import android.view.ViewGroup
import android.widget.Button
import android.widget.EditText
import android.widget.TextView
import androidx.test.core.app.ApplicationProvider
import ca.technomagniaque.agentbus.crypto.CertificateChainValidator
import ca.technomagniaque.agentbus.crypto.KeyAliases
import ca.technomagniaque.agentbus.crypto.NiveauMaterielCle
import ca.technomagniaque.agentbus.federation.AccesPasserelle
import ca.technomagniaque.agentbus.federation.MaZone
import ca.technomagniaque.agentbus.federation.MaZoneStore
import ca.technomagniaque.agentbus.federation.NiveauCriticite
import ca.technomagniaque.agentbus.federation.RattachementGroupe
import ca.technomagniaque.agentbus.federation.TypeClientZone
import ca.technomagniaque.agentbus.federation.TypeControleur
import ca.technomagniaque.agentbus.tls.ClientIdentity
import ca.technomagniaque.agentbus.tls.TestPki
import ca.technomagniaque.agentbus.ui.MainActivity
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.Robolectric
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import org.robolectric.shadows.ShadowAlertDialog
import org.robolectric.shadows.ShadowToast
import java.security.KeyPair
import java.security.PublicKey
import java.security.cert.X509Certificate
import java.time.Clock
import java.time.Duration
import java.time.Instant
import java.time.ZoneOffset

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35])
class ClesEtHorlogeP6Test {

    private fun creerZone(pki: TestPki, machine: String = "mob-p6"): MaZone = MaZone(
        zoneId = "zone-a",
        nomZone = "Zone A",
        organisationId = "organisation-a",
        nomOrganisation = "Organisation A",
        caPem = CertificateChainValidator.toPem(listOf(pki.caCert)),
        caSha256 = CertificateChainValidator.sha256Certificat(pki.caCert),
        identiteMachine = machine,
        cnCertificat = KeyAliases.cnTls(machine),
        serveurInscriptionUrl = "https://join.zone-a.example:8443",
        typeClient = TypeClientZone.TELEPHONE,
        groupe = RattachementGroupe("principal", TypeControleur.PRINCIPAL, "claude@serveur-a"),
        criticite = NiveauCriticite.STANDARD,
        acces = listOf(AccesPasserelle("gw.zone-a.example", 8883)),
        inscritLe = "2026-12-20T00:00:00Z",
        confianceJson = TestPki.confianceJsonPourTest("organisation-a", "zone-a", "claude@serveur-a", "standard", pki.caCert),
    )

    @Test
    fun certificatExpireNeDitPasRevoqueEtConseilleVerifierHeure() {
        val pki = TestPki("CA P6", "Org P6")
        val machine = "mob-p6"
        val zone = creerZone(pki, machine)
        val aliasTls = zone.aliasCleTls
        val aliasOrdres = zone.aliasCleOrdres
        val leafTls = pki.client(zone.cnCertificat)
        val leafOrdres = pki.client(KeyAliases.cnOrdres(machine))

        val chaines = linkedMapOf(
            aliasTls to arrayOf(leafTls.certificate, pki.caCert),
            aliasOrdres to arrayOf(leafOrdres.certificate, pki.caCert),
        )
        val cles = linkedMapOf<String, KeyPair>(
            aliasTls to leafTls.keyPair,
            aliasOrdres to leafOrdres.keyPair,
        )

        val fournisseur = object : FournisseurClesInscription {
            override val identiteMachine: String = machine
            override fun existe(alias: String) = cles.containsKey(alias)
            override fun estInvalidee(alias: String) = false
            override fun estCertifieeEnService(alias: String) = true
            override fun assurerCleMaterielle(alias: String, defi: ByteArray) = NiveauMaterielCle.STRONGBOX
            override fun niveauMateriel(alias: String) = NiveauMaterielCle.STRONGBOX
            override fun construireCsrPem(alias: String) = error("non utilise")
            override fun clePublique(alias: String): PublicKey = cles.getValue(alias).public
            override fun certificatActuel(alias: String): X509Certificate? = chaines[alias]?.firstOrNull()
            override fun importerChaine(alias: String, chaine: Array<X509Certificate>) { chaines[alias] = chaine }
        }

        val transport = object : TransportHttpsInscription {
            override fun postOuverture(url: String, chemin: String, corpsOctets: ByteArray, maxReponseOctets: Int) =
                error("aucun appel réseau attendu")
            override fun postPinne(url: String, chemin: String, corpsOctets: ByteArray, caCert: X509Certificate, maxReponseOctets: Int) =
                error("aucun appel réseau attendu")
            override fun postMtls(
                url: String,
                chemin: String,
                corpsOctets: ByteArray,
                caCert: X509Certificate,
                identiteClient: ClientIdentity,
                alternateSigner: java.security.Provider?,
                maxReponseOctets: Int,
            ): ReponseHttpsBrute = error("aucun appel réseau attendu pour un certificat déjà expiré localement")
        }

        val exp = minOf(leafTls.certificate.notAfter.toInstant(), leafOrdres.certificate.notAfter.toInstant())
        val apresExpiration = exp.plus(Duration.ofMinutes(5))
        val client = ClientInscription(
            transport = transport,
            fournisseurClesParMachine = { fournisseur },
            fournisseurAttestationParMachine = { null },
            planificateur = object : PlanificateurRenouvellement {
                override fun planifier(alias: String, declencherA: Instant) = Unit
                override fun annuler(alias: String) = Unit
            },
            clock = Clock.fixed(apresExpiration, ZoneOffset.UTC),
        )

        val identite = ClientIdentity(aliasTls, { leafTls.keyPair.private }, { chaines.getValue(aliasTls) })
        val res = client.renouvelerSiNecessaire(zone, identite)
        assertTrue("Refus attendu : $res", res is ResultatRenouvellement.Refus)
        val refus = res as ResultatRenouvellement.Refus
        assertTrue(refus.estDefinitif)
        assertFalse(
            "A65 : un certificat expiré ne doit pas être présenté comme appareil_revoque : ${refus.erreur.code}",
            refus.erreur.code == "appareil_revoque",
        )
        val texte = refus.erreur.texteComplet
        assertFalse(
            "A65 : un certificat expiré ne doit jamais afficher le mot « révoqué » : $texte",
            texte.contains("révoq", ignoreCase = true) || texte.contains("revoq", ignoreCase = true),
        )
        assertTrue(
            "A65 : doit expliquer l'expiration : $texte",
            texte.contains("expir", ignoreCase = true),
        )
        assertTrue(
            "A65 : doit conseiller de vérifier la date/heure du téléphone : $texte",
            texte.contains("heure", ignoreCase = true) && texte.contains("date", ignoreCase = true),
        )

        val decision = DecisionRenouvellement.evaluer(refus, exp, apresExpiration)
        assertNotNull(decision.alerteMessage)
        assertFalse(
            "A65 : l'alerte utilisateur ne doit pas non plus dire « révoqué » : ${decision.alerteMessage}",
            decision.alerteMessage!!.contains("révoq", ignoreCase = true),
        )
    }

    @Test
    fun cleOrdresInvalideeAfficheMessageCoupeEtDemandeNouvelleInvitation() {
        val ctx = ApplicationProvider.getApplicationContext<Context>()
        androidx.work.testing.WorkManagerTestInitHelper.initializeTestWorkManager(ctx)
        val store = MaZoneStore(ctx)
        val pki = TestPki("CA P6 UI", "Org P6 UI")
        store.enregistrerNouvelleZone(creerZone(pki))

        try {
            val hookField = MainActivity::class.java.declaredFields.firstOrNull {
                it.name == "verificationCleOrdresInvalideePourTest"
            }
            assertNotNull(
                "A66 : MainActivity doit vérifier estInvalidee sur la clé d'ordres (hook de test absent)",
                hookField,
            )
            hookField!!.isAccessible = true
            hookField.set(null, { _: String -> true } as (String) -> Boolean)

            try {
                val controller = Robolectric.buildActivity(MainActivity::class.java).create().start().resume()
                val activity = controller.get()

                val orderText = MainActivity::class.java.getDeclaredField("orderText").apply { isAccessible = true }.get(activity) as EditText
                val orderStatus = MainActivity::class.java.getDeclaredField("orderStatus").apply { isAccessible = true }.get(activity) as TextView
                orderText.setText("verifier sauvegardes")

                val boutons = mutableListOf<Button>()
                fun chercher(v: View) {
                    if (v is Button) boutons += v
                    if (v is ViewGroup) {
                        for (i in 0 until v.childCount) chercher(v.getChildAt(i))
                    }
                }
                chercher(activity.window.decorView)
                val btnOrdre = boutons.first { it.text.toString().contains("Signer (empreinte)", ignoreCase = true) }
                btnOrdre.performClick()

                assertNull(
                    "A66 : aucun dialogue de signature ne doit s'ouvrir quand la clé d'ordres est invalidée",
                    ShadowAlertDialog.getLatestAlertDialog(),
                )
                val statusText = orderStatus.text.toString()
                val dernierToast = ShadowToast.getTextOfLatestToast().orEmpty()
                assertTrue(
                    "A66 : doit afficher « Vos ordres sont coupés, demandez une nouvelle invitation » (status='$statusText', toast='$dernierToast')",
                    statusText.contains("Vos ordres sont coupés", ignoreCase = true) &&
                        statusText.contains("nouvelle invitation", ignoreCase = true),
                )
                assertTrue(
                    "A66 : le toast doit aussi prévenir clairement : '$dernierToast'",
                    dernierToast.contains("Vos ordres sont coupés", ignoreCase = true) &&
                        dernierToast.contains("nouvelle invitation", ignoreCase = true),
                )
                assertEquals("verifier sauvegardes", orderText.text.toString())
                controller.destroy()
            } finally {
                hookField.set(null, null)
            }
        } finally {
            store.quitterZone(true, {})
        }
    }
}
