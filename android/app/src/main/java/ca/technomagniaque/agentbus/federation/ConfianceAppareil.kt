package ca.technomagniaque.agentbus.federation

import ca.technomagniaque.agentbus.provisionnement.InvitationCrypto
import java.time.Instant

data class OuvertureConfianceVerifiee(
    val confianceJson: String,
    val confiance: ConfianceLocale,
    val controleurGroupe: String?,
)

/**
 * Confiance réduite remise à un appareil avec son invitation (§ 7, `confiance_appareil.py`).
 *
 * Scellée en v2 avec `K2`, l'organisation et `controleur_groupe` par l'initiateur de l'invitation ;
 * vérifiée par l'appareil avant toute création de clé ou écriture locale.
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
     * Vérifie `controleur_groupe`, le bloc `confiance` et son `sceau` v2 dans la réponse brute
     * d'`ouvrir` (§ 7).
     */
    fun verifierOuverture(corps: String, cleTemoin: ByteArray): OuvertureConfianceVerifiee {
        val c = LectureStricteProtocole.lireObjetJsonStrict(corps, MAX_OUVERTURE)
        val organisation = LectureStricteProtocole.identifiant(c["organisation"], "organisation")
        val texte = LectureStricteProtocole.chaine(c["confiance"], MAX_APPAREIL, "confiance")
        val sceau = LectureStricteProtocole.base64Strict(c["sceau"], 32, "sceau", exact = 32)
        if (!c.containsKey("controleur_groupe")) {
            LectureStricteProtocole.refus("controleur_groupe : champ absent", "champ_invalide")
        }
        val chef = InvitationCrypto.controleurGroupe(c["controleur_groupe"])
        val attendu = InvitationCrypto.sceauConfiance(cleTemoin, organisation, chef, texte)
        if (!InvitationCrypto.preuveValide(attendu, sceau)) {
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
        return OuvertureConfianceVerifiee(texte, confiance, chef)
    }

    /** Vérifie que l'`OU` du certificat correspond à `controleur_groupe` (`principal` si `null`). */
    fun exigerGroupe(chef: String?, groupe: String) {
        val attendu = if (chef == null) {
            LectureStricteProtocole.PRINCIPAL
        } else {
            LectureStricteProtocole.lireAdresseStricte(chef, "controleur_groupe").machine
        }
        if (attendu != groupe) {
            LectureStricteProtocole.refus(
                "ce contrôleur ne dirige pas le groupe de cet appareil",
                "confiance_incoherente",
            )
        }
    }

    /** Vérifie chaque certificat reçu (inscription et renouvellement) avec la confiance scellée et `controleur_groupe`. */
    fun verifierCertificat(
        certPem: String,
        confiance: ConfianceLocale,
        organisation: String,
        chef: String?,
        maintenant: Instant,
    ): CertificatMembreVerifie {
        val cert = confiance.verifierCertificat(certPem, organisation, maintenant)
        exigerGroupe(chef, cert.ou.orEmpty())
        return cert
    }
}
