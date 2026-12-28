package ca.technomagniaque.agentbus.federation

import ca.technomagniaque.agentbus.bus.Address
import ca.technomagniaque.agentbus.bus.BusProtocol
import ca.technomagniaque.agentbus.bus.CanonicalJson
import ca.technomagniaque.agentbus.bus.TestVectors
import ca.technomagniaque.agentbus.bus.TestVectors.list
import ca.technomagniaque.agentbus.bus.TestVectors.obj
import ca.technomagniaque.agentbus.crypto.CertificateChainValidator
import ca.technomagniaque.agentbus.tls.TestPki
import ca.technomagniaque.agentbus.ui.MainActivity
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.Robolectric
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

/**
 * Essai Point 2 :
 * - rejeu complet des 41 vecteurs `cles_ordres` et des 12 vecteurs `cles_accordees` ;
 * - une clé sans accord d'administrateur ne vaut rien (`cle_ordres_inconnue`) ;
 * - l'application indique clairement « en attente de l'accord d'un administrateur ».
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35])
class ClesOrdresPoint2Test {

    @Test
    fun vecteurs41ClesOrdresEt12ClesAccordeesRejouesExactement() {
        val vecteurs = obj(TestVectors.load("vecteurs-enveloppes-v1.json"))
        val conf = ConfianceLocale.depuisJson(obj(vecteurs["confiances"])["complete"] as String)
        val maintenant = LectureStricteProtocole.dateUtcStrict(vecteurs["maintenant"], "maintenant")

        val clesOrdresVecteurs = list(vecteurs["cles_ordres"]).map { obj(it) }
        assertEquals(41, clesOrdresVecteurs.size)

        for (c in clesOrdresVecteurs) {
            val nom = c["nom"] as String
            val doc = c["document"] as String
            val attendu = obj(c["attendu"])
            val valide = attendu["valide"] as Boolean
            if (valide) {
                val res = ClesOrdres.verifierClesOrdres(doc, conf, maintenant)
                assertTrue(res.empreinte.length == 64)
            } else {
                val codeAttendu = attendu["code"] as String
                try {
                    ClesOrdres.verifierClesOrdres(doc, conf, maintenant)
                    fail("vecteur cles_ordres '$nom' devait être refusé avec '$codeAttendu'")
                } catch (e: ErreurFederationProtocole) {
                    assertEquals("cles_ordres '$nom' (${e.message})", codeAttendu, e.code)
                }
            }
        }

        val clesOrdresParNom = clesOrdresVecteurs.associateBy { it["nom"] as String }
        val regParNom = list(vecteurs["reglages"]).map { obj(it) }.associateBy { it["nom"] as String }
        val idsParNom = list(vecteurs["identifiants"]).map { obj(it) }.associateBy { it["nom"] as String }

        val clesAccordeesVecteurs = list(vecteurs["cles_accordees"]).map { obj(it) }
        assertEquals(12, clesAccordeesVecteurs.size)

        for (c in clesAccordeesVecteurs) {
            val nom = c["nom"] as String
            val docBrut = clesOrdresParNom.getValue(c["document"] as String)["document"] as String
            val regBruts = list(c["reglages"]).map { regParNom.getValue(it as String)["document"] as String }
            val idsBruts = list(c["identifiants"]).map { idsParNom.getValue(it as String)["document"] as String }
            val (vigueur, ecartes) = RegistreIdentifiants.enVigueur(
                documentsIdentifiantsBruts = idsBruts,
                reglagesBruts = regBruts,
                clesOrdresBruts = listOf(docBrut),
                confiance = conf,
                maintenant = maintenant,
            )
            assertTrue("ecartes inattendus pour '$nom' : $ecartes", ecartes.isEmpty())

            val compte = c["compte"] as Boolean
            val machine = c["machine"] as String
            val groupe = c["groupe"] as String
            val cle = c["cle"] as String
            if (compte) {
                vigueur.exigerCleOrdres("zone-a", machine, groupe, cle)
                assertEquals(StatutCleOrdres.ACCORDEE, vigueur.statutCleOrdres("zone-a", machine, groupe, cle))
            } else {
                assertEquals(
                    StatutCleOrdres.EN_ATTENTE_ACCORD_ADMINISTRATEUR,
                    vigueur.statutCleOrdres("zone-a", machine, groupe, cle),
                )
                try {
                    vigueur.exigerCleOrdres("zone-a", machine, groupe, cle)
                    fail("cles_accordees '$nom' devait refuser cle_ordres_inconnue")
                } catch (e: ErreurFederationProtocole) {
                    assertEquals("cles_accordees '$nom'", "cle_ordres_inconnue", e.code)
                }
            }
        }
    }

    @Test
    fun avisCleOrdresInconnueEtAnnonceClesOrdresEtInterfaceIndiquentAttenteAccordAdministrateur() {
        val avis = AvisRefusPasserelle(id = "ordre-1", code = "cle_ordres_inconnue", raison = "clé non accordée")
        assertTrue(
            "message doit dire clairement en attente de l'accord d'un administrateur : ${avis.messageLisible()}",
            avis.messageLisible().contains("en attente de l'accord d'un administrateur", ignoreCase = true),
        )

        val caHl = TestPki("CA HL", "organisation-a")
        val caApp = TestPki("CA App", "organisation-a")
        val zone = MaZone(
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
        var rejet: ErreurFederationProtocole? = null
        BusProtocol.parseIncoming(
            me = Address("telephone", "mob-1", "inst1"),
            topic = "federation/v1/descente/OU=principal,CN=telephone-mob-1",
            payload = CanonicalJson.compact(mapOf("v" to 1, "cles_ordres" to emptyList<String>())).toByteArray(),
            zone = zone,
            confiance = zone.confianceLocale(),
            onRejetEnveloppe = { rejet = it },
        )
        assertNull("une annonce cles_ordres valide ne doit pas être rejetée ($rejet)", rejet)

        // Vérifie que l'interface principale affiche « en attente de l'accord d'un administrateur » quand une zone est jointe
        val ctx = androidx.test.core.app.ApplicationProvider.getApplicationContext<android.content.Context>()
        androidx.work.testing.WorkManagerTestInitHelper.initializeTestWorkManager(ctx)
        val store = MaZoneStore(ctx)
        store.enregistrerNouvelleZone(zone)
        try {
            val activity = Robolectric.buildActivity(MainActivity::class.java).create().get()
            val champsTexte = (0 until (activity.window.decorView as android.view.ViewGroup).childCount)
            assertTrue(champsTexte.count() > 0)
            val textes = mutableListOf<String>()
            fun collecter(v: android.view.View) {
                if (v is android.widget.TextView) textes += v.text.toString()
                if (v is android.view.ViewGroup) {
                    for (i in 0 until v.childCount) collecter(v.getChildAt(i))
                }
            }
            collecter(activity.window.decorView)
            assertTrue(
                "MainActivity doit afficher 'en attente de l'accord d'un administrateur' : $textes",
                textes.any { it.contains("en attente de l'accord d'un administrateur", ignoreCase = true) },
            )
        } finally {
            store.quitterZone(true, {})
        }
    }
}
