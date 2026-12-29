package ca.technomagniaque.agentbus.provisionnement

/**
 * Explication claire en français pour chaque code d'erreur du § 7 (`PROTOCOLE-PASSERELLE.md`)
 * et pour les refus locaux d'authentification / réseau.
 */
data class ExplicationErreurInscription(
    val code: String,
    val messageSimple: String,
    val quoiFaire: String,
    val conserverClesEtReessayer: Boolean = false,
) {
    val texteComplet: String get() = "$messageSimple $quoiFaire"
}

object ErreursInscription {

    private val PAR_CODE: Map<String, ExplicationErreurInscription> = listOf(
        ExplicationErreurInscription(
            code = "invitation_inconnue",
            messageSimple = "Cette invitation est inconnue, expirée ou déjà utilisée.",
            quoiFaire = "Demandez un nouveau lien ou code d'invitation à l'administrateur de votre zone.",
        ),
        ExplicationErreurInscription(
            code = "preuve_invalide",
            messageSimple = "Le code secret saisi ne correspond pas à cette invitation.",
            quoiFaire = "Vérifiez les 16 caractères du code ou scannez à nouveau le QR code.",
        ),
        ExplicationErreurInscription(
            code = "attestation_refusee",
            messageSimple = "La passerelle a refusé l'attestation matérielle de sécurité de ce téléphone.",
            quoiFaire = "Assurez-vous que l'appareil utilise une version officielle avec sécurité matérielle (StrongBox/TEE).",
        ),
        ExplicationErreurInscription(
            code = "cle_refusee",
            messageSimple = "La clé cryptographique présentée a été refusée par la passerelle.",
            quoiFaire = "Réessayez l'inscription pour générer de nouvelles clés P-256 ou demandez une nouvelle invitation.",
        ),
        ExplicationErreurInscription(
            code = "trop_de_demandes",
            messageSimple = "Trop de demandes ont été envoyées en peu de temps.",
            quoiFaire = "Patientez environ une minute avant de réessayer.",
            conserverClesEtReessayer = true,
        ),
        ExplicationErreurInscription(
            code = "appareil_revoque",
            messageSimple = "Cet appareil a été révoqué par votre zone et n'est plus autorisé.",
            quoiFaire = "Demandez une nouvelle invitation à votre administrateur puis quittez cette zone si vous souhaitez repartir à zéro.",
        ),
        ExplicationErreurInscription(
            code = "certificat_expire",
            messageSimple = "Les certificats locaux de cet appareil sont expirés pour la date actuelle du téléphone.",
            quoiFaire = "Vérifiez que la date et l'heure du téléphone sont exactes, ou demandez une nouvelle invitation à votre administrateur.",
        ),
        ExplicationErreurInscription(
            code = "requete_invalide",
            messageSimple = "La demande envoyée est mal formée ou refusée par la passerelle.",
            quoiFaire = "Vérifiez le lien ou la saisie, ou mettez l'application à jour.",
        ),
        ExplicationErreurInscription(
            code = "aucun_identifiant_libre",
            messageSimple = "Aucun identifiant d'appareil n'est disponible dans ce groupe.",
            quoiFaire = "Demandez à votre administrateur d'ajouter un appareil libre au groupe.",
        ),
        ExplicationErreurInscription(
            code = "demande_refusee",
            messageSimple = "La passerelle a refusé cette demande d'inscription.",
            quoiFaire = "Vérifiez avec votre administrateur que l'invitation est toujours autorisée pour ce groupe.",
        ),
        ExplicationErreurInscription(
            code = "identifiant_suspendu",
            messageSimple = "Votre identifiant d'appareil est temporairement suspendu.",
            quoiFaire = "Vos clés et réglages sont conservés : l'application réessaiera automatiquement plus tard.",
            conserverClesEtReessayer = true,
        ),
        ExplicationErreurInscription(
            code = "attestation_non_prise_en_charge",
            messageSimple = "La passerelle n'accepte pas le format d'attestation de ce téléphone.",
            quoiFaire = "Mettez à jour l'application ou vérifiez les réglages d'attestation côté passerelle.",
        ),
        ExplicationErreurInscription(
            code = "erreur_interne",
            messageSimple = "La passerelle a rencontré une erreur interne passagère.",
            quoiFaire = "Votre code d'invitation n'est pas brûlé : réessayez plus tard ; vos clés sont conservées.",
            conserverClesEtReessayer = true,
        ),
        // Codes locaux de vérification / réseau :
        ExplicationErreurInscription(
            code = "serveur_non_prouve",
            messageSimple = "Le serveur n'a pas prouvé qu'il connaît votre code secret d'invitation.",
            quoiFaire = "N'insistez pas avec ce lien et vérifiez l'adresse ou le code auprès de votre administrateur.",
        ),
        ExplicationErreurInscription(
            code = "ac_invalide",
            messageSimple = "L'autorité de certification reçue ne correspond pas au certificat TLS ou à l'empreinte du lien.",
            quoiFaire = "Connexion interrompue par sécurité : ne continuez pas et contactez votre administrateur.",
        ),
        ExplicationErreurInscription(
            code = "tls_refuse",
            messageSimple = "Le serveur n'a pas établi une connexion sécurisée TLS 1.3 hybride valide.",
            quoiFaire = "Connexion interrompue par sécurité : ne continuez pas et contactez votre administrateur.",
        ),
        ExplicationErreurInscription(
            code = "nonce_invalide",
            messageSimple = "La réponse du serveur ne porte pas notre jeton aléatoire unique.",
            quoiFaire = "Réponse rejetée par sécurité (possible rejeu) : réessayez l'opération.",
        ),
        ExplicationErreurInscription(
            code = "sceau_invalide",
            messageSimple = "La confiance reçue n'est pas authentifiée par le code d'invitation.",
            quoiFaire = "Inscription interrompue : demandez un nouveau lien à votre administrateur.",
        ),
        ExplicationErreurInscription(
            code = "confiance_incoherente",
            messageSimple = "Les informations annoncées ne correspondent pas à la confiance scellée.",
            quoiFaire = "Inscription interrompue : contactez votre administrateur.",
        ),
        ExplicationErreurInscription(
            code = "confiance_trop_grande",
            messageSimple = "La confiance reçue dépasse la taille maximale autorisée (32 Kio).",
            quoiFaire = "Demandez à votre administrateur de publier les révocations dans une liste signée.",
        ),
        ExplicationErreurInscription(
            code = "champ_invalide",
            messageSimple = "La réponse reçue est incomplète ou mal formée.",
            quoiFaire = "Vérifiez que la passerelle et l'application sont à la même version.",
        ),
        ExplicationErreurInscription(
            code = "organisation_hors_zone",
            messageSimple = "L'organisation annoncée ne gère pas cette zone.",
            quoiFaire = "Inscription interrompue : vérifiez l'invitation auprès de votre administrateur.",
        ),
        ExplicationErreurInscription(
            code = "destinataire_joker",
            messageSimple = "L'adresse de contrôleur de groupe ne peut pas contenir de joker.",
            quoiFaire = "Demandez une nouvelle invitation à votre administrateur.",
        ),
        ExplicationErreurInscription(
            code = "reponse_trop_longue",
            messageSimple = "La réponse reçue du serveur dépasse la taille maximale autorisée.",
            quoiFaire = "Vérifiez l'adresse saisie et contactez votre administrateur.",
        ),
        ExplicationErreurInscription(
            code = "delai_depasse",
            messageSimple = "Le serveur met trop de temps à répondre.",
            quoiFaire = "Vérifiez votre connexion Internet et réessayez dans un instant.",
            conserverClesEtReessayer = true,
        ),
        ExplicationErreurInscription(
            code = "reseau_indisponible",
            messageSimple = "Impossible de joindre le serveur d'inscription.",
            quoiFaire = "Vérifiez l'adresse saisie et votre connexion réseau puis réessayez.",
            conserverClesEtReessayer = true,
        ),
    ).associateBy { it.code }

    val CODES_PROTOCOLE_7: Set<String> = setOf(
        "invitation_inconnue",
        "preuve_invalide",
        "attestation_refusee",
        "cle_refusee",
        "trop_de_demandes",
        "appareil_revoque",
        "requete_invalide",
        "aucun_identifiant_libre",
        "demande_refusee",
        "identifiant_suspendu",
        "attestation_non_prise_en_charge",
        "erreur_interne",
    )

    fun expliquer(code: String, messageServeur: String? = null): ExplicationErreurInscription =
        PAR_CODE[code] ?: ExplicationErreurInscription(
            code = code,
            messageSimple = messageServeur?.takeIf { it.isNotBlank() } ?: "Erreur inattendue ($code).",
            quoiFaire = "Réessayez ou contactez l'administrateur de votre zone.",
        )
}
