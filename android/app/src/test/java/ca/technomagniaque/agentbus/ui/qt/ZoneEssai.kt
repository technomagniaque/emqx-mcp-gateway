package ca.technomagniaque.agentbus.ui.qt

import ca.technomagniaque.agentbus.bus.BusMessage
import ca.technomagniaque.agentbus.crypto.CertificateChainValidator
import ca.technomagniaque.agentbus.federation.AccesPasserelle
import ca.technomagniaque.agentbus.federation.MaZone
import ca.technomagniaque.agentbus.federation.NiveauCriticite
import ca.technomagniaque.agentbus.federation.RattachementGroupe
import ca.technomagniaque.agentbus.federation.TypeControleur
import ca.technomagniaque.agentbus.tls.TestPki

/** Données communes aux essais de la nouvelle interface. */
internal object ZoneEssai {
    val zone: MaZone by lazy {
        val caApp = TestPki("CA App", "Org A")
        val caHl = TestPki("CA HL", "Org A")
        MaZone(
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
            inscritLe = "2026-01-02T03:04:05Z",
            confianceJson = TestPki.confianceJsonPourTest(
                "organisation-a", "zone-a", "claude@serveur-a", "standard", caApp.caCert, caHl.caCert,
            ),
        )
    }

    fun message(
        id: String,
        de: String = "agent@serveur-b/x1",
        texte: String = "bonjour",
        recu: String = "2026-06-15T18:30:00Z",
        zoneOrigine: String? = "zone-a",
    ) = BusMessage(
        id = id, from = de, to = "agent@mob-1", text = texte, thread = null, replyTo = null, data = null,
        sentAt = null, senderAccount = "", receivedAt = recu, zoneOrigine = zoneOrigine, zoneDestination = "zone-a",
    )
}
