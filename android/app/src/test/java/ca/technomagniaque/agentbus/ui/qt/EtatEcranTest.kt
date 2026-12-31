package ca.technomagniaque.agentbus.ui.qt

import ca.technomagniaque.agentbus.bus.AgentPresence
import ca.technomagniaque.agentbus.bus.CanonicalJson
import ca.technomagniaque.agentbus.mqtt.BusState
import ca.technomagniaque.agentbus.mqtt.StatutListeAgents
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.time.Instant
import java.time.ZoneId

/** § 6, points 1, 2, 3 et 6 : ce que la nouvelle interface reçoit de Kotlin. */
class EtatEcranTest {

    private val toronto = ZoneId.of("America/Toronto")
    private val maintenant = Instant.parse("2026-06-15T20:00:00Z")

    private fun entrees(
        bus: BusState = BusState(connection = "connecté"),
        avecZone: Boolean = true,
        erreurZone: String? = null,
        accesRetire: Boolean = false,
        invitation: InvitationEcran = InvitationEcran(),
        envoyes: List<MessageEnvoye> = emptyList(),
        fuseau: ZoneId = toronto,
    ) = EntreesEcran(
        zone = if (avecZone) ZoneEssai.zone else null,
        erreurZone = erreurZone,
        bus = bus,
        accesRetire = accesRetire,
        invitation = invitation,
        envoyes = envoyes,
        fuseau = fuseau,
        maintenant = maintenant,
    )

    @Suppress("UNCHECKED_CAST")
    private fun json(e: EntreesEcran): Map<String, Any?> =
        CanonicalJson.parse(EtatEcran.fabriquer(e).toJson()) as Map<String, Any?>

    @Suppress("UNCHECKED_CAST")
    private fun Map<String, Any?>.bloc(nom: String) = this[nom] as Map<String, Any?>

    @Suppress("UNCHECKED_CAST")
    private fun Map<String, Any?>.liste(nom: String) = this[nom] as List<Map<String, Any?>>

    // --- point 1 : situations -------------------------------------------------

    @Test
    fun sansZone() {
        val j = json(entrees(avecZone = false, bus = BusState()))
        assertEquals("1", j["v"].toString())
        assertEquals("aucune", j.bloc("zone")["statut"])
        assertEquals("sans_zone", j.bloc("connexion")["code"])
        assertTrue(j.liste("conversations").isEmpty())
    }

    @Test
    fun zoneIllisible() {
        val j = json(entrees(avecZone = false, erreurZone = "fichier abîmé"))
        assertEquals("illisible", j.bloc("zone")["statut"])
        assertEquals("fichier abîmé", j.bloc("zone")["erreur"])
    }

    @Test
    fun connecteEtCoupe() {
        val c = json(entrees())
        assertEquals("inscrite", c.bloc("zone")["statut"])
        assertEquals("Zone A", c.bloc("zone")["nom"])
        assertEquals("connecte", c.bloc("connexion")["code"])
        fun code(texte: String) = json(entrees(BusState(connection = texte))).bloc("connexion")["code"]
        assertEquals("en_cours", code("connexion… (gw.exemple.org:8883)"))
        assertEquals("en_cours", code("reconnexion…"))
        assertEquals("coupe", code("échec de connexion"))
        assertEquals("coupe", code("déconnecté"))
        assertEquals("sans_reseau", code("pas de réseau"))
    }

    @Test
    fun revoqueSeulementSiPasConnecte() {
        assertEquals("revoque", json(entrees(BusState(connection = "échec de connexion"), accesRetire = true)).bloc("connexion")["code"])
        assertEquals("connecte", json(entrees(accesRetire = true)).bloc("connexion")["code"])
    }

    @Test
    fun a132_listeDagentsVideNonRecueNonPermise() {
        fun statut(s: StatutListeAgents, conn: String = "connecté", agents: List<AgentPresence> = emptyList()) =
            json(entrees(BusState(connection = conn, statutListeAgents = s, agents = agents))).bloc("agents")["statut"]
        assertEquals("vide", statut(StatutListeAgents.RECUE))
        assertEquals("non_recue", statut(StatutListeAgents.NON_RECUE))
        assertEquals("non_permise", statut(StatutListeAgents.NON_PERMISE))
        assertEquals("une liste reçue avant une coupure n'est plus à jour", "non_recue", statut(StatutListeAgents.RECUE, "déconnecté"))
        val presents = listOf(AgentPresence("agent@serveur-b/x1", "en ligne", ""))
        assertEquals("recue", statut(StatutListeAgents.RECUE, agents = presents))
        assertEquals("non_recue", statut(StatutListeAgents.RECUE, "déconnecté", presents))
    }

    // --- point 2 : heure du téléphone (A131) -----------------------------------

    @Test
    fun a131_memeMessageALHeureDuTelephone() {
        fun heure(z: String) = HeureLocale.heure("2026-06-15T18:30:00Z", ZoneId.of(z))
        assertEquals("14:30", heure("America/Toronto"))
        assertEquals("20:30", heure("Europe/Paris"))
        assertEquals("18:30", heure("UTC"))
        val m = json(entrees(BusState(connection = "connecté", inbox = listOf(ZoneEssai.message("1")))))
            .liste("conversations").single().liste("messages").single()
        assertEquals("14:30", m["heure"])
    }

    @Test
    fun a131_changementDHeure() {
        // Toronto passe à l'heure normale le 1er novembre 2026 à 6 h UTC.
        assertEquals("01:59", HeureLocale.heure("2026-11-01T05:59:00Z", toronto))
        assertEquals("01:01", HeureLocale.heure("2026-11-01T06:01:00Z", toronto))
        // Et à l'heure d'été le 8 mars 2026 à 7 h UTC.
        assertEquals("01:59", HeureLocale.heure("2026-03-08T06:59:00Z", toronto))
        assertEquals("03:01", HeureLocale.heure("2026-03-08T07:01:00Z", toronto))
    }

    @Test
    fun jourSelonLeTelephoneEtHeureIllisible() {
        assertEquals("", HeureLocale.jour("2026-06-15T05:00:00Z", toronto, maintenant))
        assertEquals("hier", HeureLocale.jour("2026-06-15T03:00:00Z", toronto, maintenant))
        assertEquals("1 juin", HeureLocale.jour("2026-06-01T15:00:00Z", toronto, maintenant))
        assertEquals("31 décembre 2025", HeureLocale.jour("2025-12-31T15:00:00Z", toronto, maintenant))
        assertEquals("", HeureLocale.heure("n'importe quoi", toronto))
    }

    // --- point 3 : aucun secret -------------------------------------------------

    @Test
    fun aucunChampSensibleDansLeJson() {
        val z = ZoneEssai.zone
        val code = "ABCD-EFGH-JKMN-PQRS"
        val inv = InvitationEcran(
            phase = PhaseInvitation.REFUS,
            message = "refus de https://gw.exemple.org:8443/join#d=eyJzZWNyZXQiOjF9 code $code ou ABCDEFGHJKMNPQRS\n${z.caPem}",
        )
        val bus = BusState(
            connection = "échec de connexion",
            lastError = "TLS : ${z.caPem} ; lien #d=eyJzZWNyZXQiOjF9",
            avertissementStockage = "code $code",
        )
        val texte = EtatEcran.fabriquer(entrees(bus = bus, invitation = inv)).toJson()
        val interdits = listOf(
            "BEGIN CERTIFICATE", "PRIVATE KEY", z.caPem.lines()[1], z.caSha256, z.aliasCleTls, z.aliasCleOrdres,
            "#d=eyJ", code, "ABCDEFGHJKMNPQRS", "confiance", "ca_pem",
        )
        assertEquals(emptyList<String>(), interdits.filter { texte.contains(it) })
    }

    @Test
    fun listeFermeeDesClesDuJson() {
        val bus = BusState(
            connection = "connecté",
            statutListeAgents = StatutListeAgents.RECUE,
            agents = listOf(AgentPresence("agent@serveur-b/x1", "en ligne", "")),
            inbox = listOf(ZoneEssai.message("1")),
            lastError = "x",
        )
        val trouvees = sortedSetOf<String>()
        fun visiter(v: Any?) {
            when (v) {
                is Map<*, *> -> v.forEach { (k, x) -> trouvees += k as String; visiter(x) }
                is List<*> -> v.forEach { visiter(it) }
            }
        }
        visiter(json(entrees(bus)))
        assertEquals("toute nouvelle clé doit être relue ici : aucune ne doit porter un secret", EtatEcran.CLES_PERMISES.toSortedSet(), trouvees)
    }

    // --- point 6 : texte hostile -------------------------------------------------

    @Test
    fun texteHostileGardeEnTexteBrut() {
        val html = "<img src=x onerror=alert(1)><b>gras</b> [lien](javascript:1)"
        val conv = json(entrees(BusState(connection = "connecté", inbox = listOf(ZoneEssai.message("1", texte = html)))))
            .liste("conversations").single()
        assertEquals("les balises restent visibles telles quelles", html, conv.liste("messages").single()["texte"])
    }

    @Test
    fun retourDroiteGaucheRenduVisible() {
        assertEquals("fichier\uFFFDgpj.exe", TexteSur.message("fichier\u202Egpj.exe"))
        assertEquals("a\uFFFDb\uFFFDc", TexteSur.nom("a\u2066b\nc", 80))
        assertEquals("ligne 1\nligne 2", TexteSur.message("ligne 1\nligne 2"))
    }

    @Test
    fun dixMilleCaracteresEntiersEtAuDelaCoupeAnnoncee() {
        val dixMille = "é".repeat(10_000)
        assertEquals(dixMille, TexteSur.message(dixMille))
        val long = TexteSur.message("a".repeat(TexteSur.MAX_MESSAGE - 1) + "😀" + "b".repeat(500))
        assertTrue("la coupe doit se voir", long.contains("coupé"))
        assertFalse("jamais un demi-caractère", long.any { it.isSurrogate() })
    }

    @Test
    fun beaucoupDeGrosMessagesRestentBornes() {
        val gros = (1..200).map { ZoneEssai.message("$it", texte = "x".repeat(20_000), recu = "2026-06-15T18:%02d:%02dZ".format(it / 60, it % 60)) }
        val e = EtatEcran.fabriquer(entrees(BusState(connection = "connecté", inbox = gros)))
        assertTrue("taille : ${e.toJson().length}", e.toJson().length < 2_000_000)
        val conv = e.conversations.single()
        assertEquals("les plus récents sont gardés", "200", conv.messages.last().id)
        assertTrue("les absents sont comptés", conv.masques > 0)
        assertEquals(200, conv.masques + conv.messages.size)
    }

    // --- conversations -------------------------------------------------------------

    @Test
    fun conversationParAgentTrieeAvecMesEnvois() {
        val inbox = listOf(
            ZoneEssai.message("b", texte = "réponse", recu = "2026-06-15T18:31:00Z"),
            ZoneEssai.message("a", texte = "début", recu = "2026-06-15T18:29:00Z", de = "agent@serveur-b/autre"),
            ZoneEssai.message("c", de = "claude@serveur-c/1", zoneOrigine = "zone-b", recu = "2026-06-15T19:00:00Z"),
        )
        val envoyes = listOf(MessageEnvoye("m1", "agent@serveur-b", "ma question", Instant.parse("2026-06-15T18:30:00Z"), "bus-1"))
        val e = EtatEcran.fabriquer(entrees(BusState(connection = "connecté", inbox = inbox, messagesEnAttenteIds = listOf("bus-1")), envoyes = envoyes))
        assertEquals(listOf("claude@serveur-c · zone-b", "agent@serveur-b"), e.conversations.map { it.cle })
        val fil = e.conversations[1].messages
        assertEquals(listOf("début", "ma question", "réponse"), fil.map { it.texte })
        assertEquals(listOf(false, true, false), fil.map { it.deMoi })
        assertEquals("en_attente", fil[1].remise)
        assertEquals("le contrôleur du groupe est toujours proposé", "claude@serveur-a", e.destinataires.first().cle)
        assertEquals("zone-b", e.destinataires.first { it.cle.contains("serveur-c") }.zone)
        assertEquals(3, e.destinataires.size)
    }
}
