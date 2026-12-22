package ca.technomagniaque.agentbus.provisionnement

import ca.technomagniaque.agentbus.federation.CheminLien
import ca.technomagniaque.agentbus.federation.NiveauCriticite
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import java.time.Clock
import java.time.Duration
import java.time.Instant
import java.time.ZoneOffset

class InvitationOuvertureTest {

    private val maintenant = Instant.parse("2026-12-22T22:00:00Z")

    private fun invitationValide(): String = InvitationProxy.creer(
        serviceInscriptionUrl = "https://join.zone-a.example:8443",
        proxyHost = "gw.zone-a.example",
        proxyPort = 8883,
        cheminLien = CheminLien.WAN_SANS_VPN,
        caSha256 = "a".repeat(64),
        codeCourt = "ABCD-EFGH-JKMN-PQRS",
        expire = maintenant.plus(Duration.ofHours(2)),
        zoneId = "zone-a",
        nomZone = "Zone A",
        organisationId = "org-a",
        nomOrganisation = "Organisation A",
        criticite = NiveauCriticite.STANDARD,
        coordinateurHost = "coord-a",
    ).versLienProfond()

    private fun extraireCorpsFonction(source: String, nomFonction: String): String {
        val debut = source.indexOf("fun $nomFonction(")
        check(debut >= 0) { "fonction '$nomFonction' introuvable dans MainActivity.kt" }
        val accoladeOuvrante = source.indexOf('{', debut)
        check(accoladeOuvrante >= 0) { "corps de '$nomFonction' introuvable dans MainActivity.kt" }
        var profondeur = 0
        for (i in accoladeOuvrante until source.length) {
            when (source[i]) {
                '{' -> profondeur++
                '}' -> {
                    profondeur--
                    if (profondeur == 0) return source.substring(accoladeOuvrante, i + 1)
                }
            }
        }
        error("accolades déséquilibrées dans '$nomFonction'")
    }

    @Test
    fun mainActivityOuvertureLienNeFaitAucuneEcritureNiReconnexion() {
        val fichier = File("src/main/java/ca/technomagniaque/agentbus/ui/MainActivity.kt")
        assertTrue("MainActivity.kt introuvable : ${fichier.absolutePath}", fichier.isFile)
        val source = fichier.readText(Charsets.UTF_8)

        val corpsIntent = extraireCorpsFonction(source, "traiterIntentInvitation")
        val corpsAnalyse = extraireCorpsFonction(source, "analyserEtAfficherInvitation")
        val corpsSaisie = extraireCorpsFonction(source, "onAnalyserInvitationSimple")
        val corpsRejoindre = extraireCorpsFonction(source, "onConfirmerRejoindre")
        val combine = listOf(corpsIntent, corpsAnalyse, corpsSaisie, corpsRejoindre).joinToString("\n")

        val appelsInterdits = listOf(
            "MaZoneStore",
            "enregistrerNouvelleZone",
            "quitterZone",
            "BusService.reselect",
            "BusService.start",
        )
        val trouves = appelsInterdits.filter { combine.contains(it) }
        assertTrue(
            "A1 : ouvrir un lien agentbus:// ne doit effectuer aucune écriture ni reconnexion ; trouvé : $trouves",
            trouves.isEmpty(),
        )
    }

    @Test
    fun controleurAfficheResumePuisRejoindreIndiqueLot4bSansEcriture() {
        val ctrl = ControleurInvitation(Clock.fixed(maintenant, ZoneOffset.UTC))
        assertTrue(ctrl.confirmerRejoindre() is ResultatRejoindreInvitation.AucuneInvitation)

        val res = ctrl.ouvrirLien(invitationValide(), maintenant)
        assertTrue("ouverture valide doit produire un résumé : $res", res is ResultatOuvertureInvitation.ApercuPret)
        assertTrue(ctrl.aInvitationEnAttente())

        val join = ctrl.confirmerRejoindre()
        assertTrue("lot 4a/4c : Rejoindre doit signaler l'indisponibilité (lot 4b) : $join", join is ResultatRejoindreInvitation.IndisponibleLot4b)
        val msg = (join as ResultatRejoindreInvitation.IndisponibleLot4b).message
        assertTrue(msg.contains("lot 4b", ignoreCase = true))
        assertTrue(msg.contains("aucune configuration", ignoreCase = true))

        val expire = ctrl.ouvrirLien(invitationValide(), maintenant.plus(Duration.ofHours(3)))
        assertTrue(expire is ResultatOuvertureInvitation.Expiree)
        assertFalse(ctrl.aInvitationEnAttente())

        ctrl.ouvrirLien(invitationValide(), maintenant)
        val invalide = ctrl.ouvrirLien("http://evil.example/join", maintenant)
        assertTrue(invalide is ResultatOuvertureInvitation.Refusee)
        assertFalse(ctrl.aInvitationEnAttente())
    }

    @Test
    fun recreationRotationDedupliqueeSansSecretSauvegardeEtRejoindreDesactive() {
        val lien = invitationValide()
        val ctrl1 = ControleurInvitation(Clock.fixed(maintenant, ZoneOffset.UTC))

        val premiere = ctrl1.ouvrirDepuisIntent(lien, maintenant, estRecreation = false)
        assertTrue("première ouverture doit afficher le résumé : $premiere", premiere is ResultatOuvertureInvitation.ApercuPret)

        val sauvegarde = ctrl1.etatASauvegarder()
        val contenuSauvegarde = sauvegarde.values.joinToString("\n")
        assertFalse("A15 : le code ne doit pas être sauvegardé", contenuSauvegarde.contains("ABCD"))
        assertFalse("A15 : le lien brut ne doit pas être sauvegardé", contenuSauvegarde.contains("agentbus://"))

        val ctrl2 = ControleurInvitation(Clock.fixed(maintenant, ZoneOffset.UTC))
        ctrl2.restaurerEtat(sauvegarde)
        val apresRotation = ctrl2.ouvrirDepuisIntent(lien, maintenant, estRecreation = true)
        assertTrue("A15 : après rotation, le même intent ne doit pas être retraité : $apresRotation", apresRotation is ResultatOuvertureInvitation.DejaTraitee)
        assertFalse("A18 : après rotation, aucune invitation ne reste en mémoire", ctrl2.aInvitationEnAttente())
        val joinApresRotation = ctrl2.confirmerRejoindre()
        assertTrue("A18 : Rejoindre après rotation doit demander de rouvrir le lien : $joinApresRotation", joinApresRotation is ResultatRejoindreInvitation.AucuneInvitation)
        assertTrue((joinApresRotation as ResultatRejoindreInvitation.AucuneInvitation).message.contains("rouvrir", ignoreCase = true))

        val reouverture = ctrl2.ouvrirDepuisIntent(lien, maintenant, estRecreation = false)
        assertTrue("un nouvel appui sur un lien doit le traiter : $reouverture", reouverture is ResultatOuvertureInvitation.ApercuPret)
        assertTrue(ctrl2.aInvitationEnAttente())
    }

    @Test
    fun reouvertureLienApresAutreLienAfficheToujoursLeNouveauLienEtRotationDesactiveRejoindre() {
        val lienA = invitationValide()
        val lienB = InvitationProxy.creer(
            serviceInscriptionUrl = "https://join.zone-b.example:8443",
            proxyHost = "gw.zone-b.example",
            proxyPort = 8883,
            cheminLien = CheminLien.WAN_SANS_VPN,
            caSha256 = "b".repeat(64),
            codeCourt = "WXYZ-2345-6789-ABCD",
            expire = maintenant.plus(Duration.ofHours(2)),
            zoneId = "zone-b",
            nomZone = "Zone B",
            organisationId = "org-b",
            nomOrganisation = "Org B",
        ).versLienProfond()

        val ctrl1 = ControleurInvitation(Clock.fixed(maintenant, ZoneOffset.UTC))
        assertTrue(ctrl1.ouvrirDepuisIntent(lienA, maintenant) is ResultatOuvertureInvitation.ApercuPret)
        assertTrue(ctrl1.ouvrirDepuisIntent(lienB, maintenant) is ResultatOuvertureInvitation.ApercuPret)

        val reouvertureA = ctrl1.ouvrirDepuisIntent(lienA, maintenant)
        assertTrue("A18 : rouvrir le lien A après B doit afficher A, reçu : $reouvertureA", reouvertureA is ResultatOuvertureInvitation.ApercuPret)
        assertEquals("zone-a", (reouvertureA as ResultatOuvertureInvitation.ApercuPret).invitation.zoneId)

        val sauvegarde = ctrl1.etatASauvegarder()
        val ctrl2 = ControleurInvitation(Clock.fixed(maintenant, ZoneOffset.UTC))
        ctrl2.restaurerEtat(sauvegarde)
        assertFalse("A18 : après rotation, aucune invitation ne reste en mémoire pour Rejoindre", ctrl2.aInvitationEnAttente())
        val joinApresRotation = ctrl2.confirmerRejoindre()
        assertTrue("A18 : confirmerRejoindre après rotation doit demander de rouvrir le lien : $joinApresRotation", joinApresRotation is ResultatRejoindreInvitation.AucuneInvitation)
    }
}
