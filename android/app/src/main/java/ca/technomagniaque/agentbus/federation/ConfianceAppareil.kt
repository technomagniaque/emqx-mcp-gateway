package ca.technomagniaque.agentbus.federation

import ca.technomagniaque.agentbus.provisionnement.InvitationCrypto

/**
 * Confiance réduite remise à un appareil avec son invitation (§ 7, `confiance_appareil.py`).
 *
 * Scellée avec `K2` par l'initiateur de l'invitation ; vérifiée par l'appareil avant toute
 * création de clé ou écriture locale.
 */
object ConfianceAppareil {
    const val MAX_APPAREIL = 32 * 1024
    const val MAX_OUVERTURE = 64 * 1024

    /** Retourne `(confiance, zone)` : une seule zone et exactement les organisations qui la gèrent. */
    fun lire(texte: String): Pair<ConfianceLocale, String> {
        if (texte.toByteArray(Charsets.UTF_8).size > MAX_APPAREIL) {
            LectureStricteProtocole.refus("confiance trop grande pour une invitation", "confiance_trop_grande")
        }
        val confiance = ConfianceLocale.depuisJson(texte)
        val zones = confiance.zones.entries.toList()
        if (zones.size != 1 || zones[0].value.organisations.toSet() != confiance.organisations.keys) {
            LectureStricteProtocole.refus(
                "un appareil connaît sa zone et les organisations qui la gèrent, rien d'autre",
                "champ_invalide",
            )
        }
        return confiance to zones[0].key
    }

    /**
     * Vérifie le bloc `confiance` et son `sceau` dans la réponse brute d'`ouvrir` (§ 7).
     * Retourne la paire `(confianceTexte, confianceLocale)`.
     */
    fun verifierOuverture(corps: String, cleTemoin: ByteArray): Pair<String, ConfianceLocale> {
        val c = LectureStricteProtocole.lireObjetJsonStrict(corps, MAX_OUVERTURE)
        val organisation = LectureStricteProtocole.identifiant(c["organisation"], "organisation")
        val texte = LectureStricteProtocole.chaine(c["confiance"], MAX_APPAREIL, "confiance")
        val sceau = LectureStricteProtocole.base64Strict(c["sceau"], 32, "sceau", exact = 32)
        if (!InvitationCrypto.preuveValide(InvitationCrypto.sceauConfiance(cleTemoin, organisation, texte), sceau)) {
            LectureStricteProtocole.refus(
                "cette confiance ne vient pas de celui qui a créé l'invitation",
                "sceau_invalide",
            )
        }
        val (confiance, nomZone) = lire(texte)
        confiance.exigerGestion(organisation, nomZone)
        val zone = confiance.zone(nomZone)
        val controleurAttendu = zone.controleurs[organisation]?.toString().orEmpty()
        if (nomZone != c["zone"] || zone.criticite != c["criticite"] || controleurAttendu != c["controleur"]) {
            LectureStricteProtocole.refus(
                "la passerelle annonce autre chose que la confiance scellée",
                "confiance_incoherente",
            )
        }
        val caPem = c["ca_pem"] as? String
            ?: LectureStricteProtocole.refus("un seul certificat PEM est attendu", "certificat_invalide")
        val autorite = ConfianceLocale.empreinte(ConfianceLocale.lireCertificatUnique(caPem))
        if (confiance.ancreDesAppareils(organisation, autorite) != true) {
            LectureStricteProtocole.refus(
                "l'autorité annoncée n'est pas celle des appareils de cette organisation",
                "confiance_incoherente",
            )
        }
        return texte to confiance
    }
}
