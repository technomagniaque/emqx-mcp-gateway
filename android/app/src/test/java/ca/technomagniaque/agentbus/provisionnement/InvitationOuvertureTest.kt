package ca.technomagniaque.agentbus.provisionnement

import ca.technomagniaque.agentbus.federation.CheminLien
import ca.technomagniaque.agentbus.federation.NiveauCriticite
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import java.time.Clock
import java.time.Duration
import java.time.Instant
import java.time.ZoneOffset

/**
 * Tests d'ouverture d'invitation (lot 4a — A1).
 * Vérifie notamment que le traitement d'un lien dans [MainActivity] ne déclenche
 * aucune écriture ni aucune reconnexion tant que l'inscription n'a pas réussi.
 */
class InvitationOuvertureTest {

    private val maintenant = Instant.parse("2026-12-22T22:00:00Z")

    private fun invitationValide(): String = InvitationProxy.creer(
        serviceInscriptionUrl = "https://join.apart.example:8443",
        proxyHost = "gw.apart.example",
        proxyPort = 8883,
        cheminLien = CheminLien.WAN_SANS_VPN,
        caSha256 = "a".repeat(64),
        codeCourt = "ABCD-EFGH-JKMN-PQRS",
        expire = maintenant.plus(Duration.ofHours(2)),
        zoneId = "apart-lab",
        nomZone = "Apart-Lab",
        organisationId = "org-etienne",
        nomOrganisation = "Étienne",
        criticite = NiveauCriticite.STANDARD,
        coordinateurHost = "agy-cli",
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
            "enregistrerMetadonneesQr",
            "saveEndpoint",
            "FederationStore",
            ".enregistrer(",
            "BusService.reselect",
            "brokerHost.setText",
            "brokerPort.setText",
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
        assertTrue("lot 4a : Rejoindre doit signaler l'indisponibilité (lot 4b) : $join", join is ResultatRejoindreInvitation.IndisponibleLot4b)
        val msg = (join as ResultatRejoindreInvitation.IndisponibleLot4b).message
        assertTrue(msg.contains("lot 4b", ignoreCase = true))
        assertTrue(msg.contains("aucune configuration", ignoreCase = true))

        // Un lien invalide ou expiré efface l'invitation en attente pour éviter toute confirmation erronée.
        val expire = ctrl.ouvrirLien(invitationValide(), maintenant.plus(Duration.ofHours(3)))
        assertTrue(expire is ResultatOuvertureInvitation.Expiree)
        assertFalse(ctrl.aInvitationEnAttente())

        ctrl.ouvrirLien(invitationValide(), maintenant)
        val invalide = ctrl.ouvrirLien("http://evil.example/join", maintenant)
        assertTrue(invalide is ResultatOuvertureInvitation.Refusee)
        assertFalse(ctrl.aInvitationEnAttente())
    }

    @Test
    fun invitationIntentTraiteeUneSeuleFoisYComprisApresRotationEtSansSecretSauvegarde() {
        val lien = invitationValide()
        val ctrl1 = ControleurInvitation(Clock.fixed(maintenant, ZoneOffset.UTC))

        val premiere = ctrl1.ouvrirDepuisIntent(lien, maintenant)
        assertTrue("première ouverture doit afficher le résumé : $premiere", premiere is ResultatOuvertureInvitation.ApercuPret)

        // Deuxième livraison dans la même instance : ignorée.
        val doublon = ctrl1.ouvrirDepuisIntent(lien, maintenant)
        assertTrue("A15 : une invitation ne doit être traitée qu'une seule fois : $doublon", doublon is ResultatOuvertureInvitation.DejaTraitee)

        // Sauvegarde d'état lors d'une rotation : aucun secret ni lien brut ni code.
        val sauvegarde = ctrl1.etatASauvegarder()
        val contenuSauvegarde = sauvegarde.values.joinToString("\n")
        assertFalse("A15 : le code ne doit pas être sauvegardé", contenuSauvegarde.contains("ABCD"))
        assertFalse("A15 : le lien brut ne doit pas être sauvegardé", contenuSauvegarde.contains("agentbus://"))

        // Recréation de l'activité après rotation avec le même intent.
        val ctrl2 = ControleurInvitation(Clock.fixed(maintenant, ZoneOffset.UTC))
        ctrl2.restaurerEtat(sauvegarde)
        val apresRotation = ctrl2.ouvrirDepuisIntent(lien, maintenant)
        assertTrue("A15 : après rotation, le même intent ne doit pas être retraité : $apresRotation", apresRotation is ResultatOuvertureInvitation.DejaTraitee)
        assertTrue("le résumé non secret reste affiché après rotation", ctrl2.aInvitationEnAttente())
        assertTrue(ctrl2.confirmerRejoindre() is ResultatRejoindreInvitation.IndisponibleLot4b)

        // Un autre lien différent est bien traité une fois.
        val autreLien = InvitationProxy.creer(
            serviceInscriptionUrl = "https://join.apart.example:8443",
            proxyHost = "gw.apart.example",
            proxyPort = 8883,
            cheminLien = CheminLien.WAN_SANS_VPN,
            caSha256 = "a".repeat(64),
            codeCourt = "WXYZ-2345-6789-ABCD",
            expire = maintenant.plus(Duration.ofHours(2)),
            zoneId = "apart-lab",
            nomZone = "Apart-Lab",
            organisationId = "org-etienne",
            nomOrganisation = "Étienne",
        ).versLienProfond()
        val nouvelle = ctrl2.ouvrirDepuisIntent(autreLien, maintenant)
        assertTrue("un nouveau lien distinct doit être traité : $nouvelle", nouvelle is ResultatOuvertureInvitation.ApercuPret)
    }
}
