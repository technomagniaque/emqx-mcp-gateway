package ca.technomagniaque.agentbus.ui.qt

import ca.technomagniaque.agentbus.federation.EnveloppeMessage
import ca.technomagniaque.agentbus.federation.MaZone
import ca.technomagniaque.agentbus.mqtt.BusState
import ca.technomagniaque.agentbus.ui.ResultatEnvoiMessage
import java.time.Instant
import java.time.ZoneId

/** Ce que le présentateur demande à l'application Android. */
interface EffetsEcran {
    fun ouvrirScanner()
    fun verifierLien(lien: String)
    fun verifierCode(adresse: String, code: String)
    fun rejoindre()
    fun envoyer(adresse: String, zoneCible: String?, texte: String): ResultatEnvoiMessage
    fun ouvrirCleOrdres()
    fun ouvrirAncienneInterface()
}

/**
 * Tient l'état de l'écran Qt et filtre ses demandes. Appelé sur le fil principal seulement.
 *
 * « Rejoindre » et « Envoyer » portent le numéro de l'état affiché : un second appui arrive avec un
 * numéro déjà consommé et ne fait rien.
 */
class PresentateurQt(
    private val effets: EffetsEcran,
    private val publier: (String) -> Unit,
    private val horloge: () -> Instant = Instant::now,
    private val fuseau: () -> ZoneId = ZoneId::systemDefault,
    private val version: String = "",
) {
    private var zone: MaZone? = null
    private var erreurZone: String? = null
    private var accesRetire = false
    private var bus = BusState()
    private var invitation = InvitationEcran()
    private var envoi = EnvoiEcran()
    private var affichage = AffichageEcran()
    private var envoyes = emptyList<MessageEnvoye>()
    private var scannerOuvert = false
    private var dernierJson: String? = null

    fun etat(): EtatEcran = EtatEcran.fabriquer(
        EntreesEcran(zone, erreurZone, bus, accesRetire, invitation, envoyes, fuseau(), horloge(), envoi, affichage, version),
    )

    /** Renvoie l'état à l'écran seulement s'il a changé, sauf si [force] (écran recréé). */
    fun rafraichir(force: Boolean = false) {
        val json = etat().toJson()
        if (!force && json == dernierJson) return
        dernierJson = json
        publier(json)
    }

    fun definirZone(zone: MaZone?, erreur: String?, accesRetire: Boolean = false) {
        if (zone?.zoneId != this.zone?.zoneId) envoyes = emptyList()
        if (zone != null) invitation = InvitationEcran(numero = invitation.numero + if (this.zone == null) 1 else 0)
        this.zone = zone
        this.erreurZone = erreur
        this.accesRetire = accesRetire
        rafraichir()
    }

    fun definirBus(bus: BusState) {
        val sortis = this.bus.messagesEnAttenteIds.toSet() - bus.messagesEnAttenteIds.toSet()
        this.bus = bus
        val refuses = bus.inbox.mapNotNull { it.avisRefus?.id }.toSet() + listOfNotNull(bus.dernierAvisRefus?.id)
        envoyes = envoyes.map { m ->
            when (m.idBus) {
                null -> m
                in refuses -> m.copy(issue = "refuse")
                in sortis -> m.copy(issue = m.issue ?: issueDeSortie(m))
                else -> m
            }
        }
        rafraichir()
    }

    private fun issueDeSortie(m: MessageEnvoye): String =
        if (horloge().isBefore(m.instant.plusSeconds(EnveloppeMessage.DUREE_DEFAUT_S))) "remis" else "expire"

    fun definirAffichage(sombre: Boolean, echelleTexte: Double) {
        affichage = AffichageEcran(sombre, echelleTexte.coerceIn(0.5, 3.0))
        rafraichir()
    }

    // --- invitation ------------------------------------------------------------------

    fun scannerFerme() {
        scannerOuvert = false
    }

    /** Une invitation peut-elle être ouverte maintenant ? Sert aussi au code scanné et au texte partagé. */
    fun commencerVerification(): Boolean {
        if (!peutOuvrirInvitation()) return false
        invitation = InvitationEcran(PhaseInvitation.VERIFICATION, numero = invitation.numero)
        rafraichir()
        return true
    }

    fun invitationPrete(titre: String, resume: String, avertissement: String?) {
        invitation = InvitationEcran(PhaseInvitation.APERCU, titre, resume, avertissement.orEmpty(), numero = invitation.numero + 1)
        rafraichir()
    }

    fun invitationRefusee(message: String) {
        invitation = InvitationEcran(PhaseInvitation.REFUS, message = message, numero = invitation.numero + 1)
        rafraichir()
    }

    /** L'invitation reste ouverte après un échec passager : l'aperçu revient avec la raison. */
    fun inscriptionEchouee(message: String, peutReessayer: Boolean) {
        invitation = if (peutReessayer) {
            invitation.copy(phase = PhaseInvitation.APERCU, message = message, numero = invitation.numero + 1)
        } else {
            InvitationEcran(PhaseInvitation.REFUS, message = message, numero = invitation.numero + 1)
        }
        rafraichir()
    }

    private fun peutOuvrirInvitation(): Boolean = zone == null && erreurZone == null &&
        invitation.phase != PhaseInvitation.VERIFICATION && invitation.phase != PhaseInvitation.INSCRIPTION

    // --- demandes de l'écran ------------------------------------------------------------

    /** `true` si la demande a été acceptée ; sinon rien n'a changé. */
    fun recevoir(json: String?): Boolean = when (val a = ActionEcran.lire(json)) {
        null -> false
        ActionEcran.ScannerQr -> peutOuvrirInvitation() && !scannerOuvert && faire {
            scannerOuvert = true
            effets.ouvrirScanner()
        }
        is ActionEcran.VerifierLien -> commencerVerification() && faire { effets.verifierLien(a.lien) }
        is ActionEcran.VerifierCode -> commencerVerification() && faire { effets.verifierCode(a.adresse, a.code) }
        is ActionEcran.Rejoindre -> rejoindre(a.numero)
        is ActionEcran.EnvoyerMessage -> envoyer(a)
        ActionEcran.OuvrirCleOrdres -> zone != null && faire { effets.ouvrirCleOrdres() }
        ActionEcran.OuvrirAncienneInterface -> faire { effets.ouvrirAncienneInterface() }
    }

    private inline fun faire(bloc: () -> Unit): Boolean {
        bloc()
        return true
    }

    private fun rejoindre(numero: Int): Boolean {
        if (zone != null || invitation.phase != PhaseInvitation.APERCU || numero != invitation.numero) return false
        invitation = invitation.copy(phase = PhaseInvitation.INSCRIPTION, message = "", numero = numero + 1)
        rafraichir()
        effets.rejoindre()
        return true
    }

    private fun envoyer(a: ActionEcran.EnvoyerMessage): Boolean {
        if (zone == null || a.numero != envoi.numero) return false
        val dest = etat().destinataires.firstOrNull { it.cle == a.destinataire } ?: return false
        val suivant = envoi.numero + 1
        // Consommé avant l'envoi : l'envoi peut faire revenir un nouvel état du bus aussitôt.
        envoi = EnvoiEcran(suivant)
        when (val r = effets.envoyer(dest.adresse, dest.zone, a.texte)) {
            is ResultatEnvoiMessage.Parti -> {
                envoyes = (envoyes + MessageEnvoye("envoi-$suivant", dest.cle, a.texte, horloge(), r.idBus)).takeLast(MAX_ENVOYES)
                envoi = EnvoiEcran(suivant, reussi = true)
            }
            is ResultatEnvoiMessage.Refuse -> envoi = EnvoiEcran(suivant, refus = r.raison)
        }
        rafraichir()
        return true
    }

    private companion object {
        const val MAX_ENVOYES = 200
    }
}
