package ca.technomagniaque.agentbus.assistant

/**
 * Contrats de surface AppFunctions (E6 — Connected Apps / assistant Gemini du téléphone), adossés
 * strictement au même [CatalogueOutilsFerme] que l'écran Assistant Gemini Nano local.
 *
 * Note technique vérifiée sur `androidx.appfunctions:appfunctions:1.0.0` (2026-12-22,
 * `aar-metadata.properties`) : la bibliothèque Jetpack stable exige `minCompileSdk = 37` et
 * `minAndroidGradlePluginVersion = 9.1.0`. L'image Docker actuelle épingle `compileSdk = 36` et
 * `AGP 8.9.1`. Cette classe expose donc exactement les signatures suspendues, la KDoc et les DTO
 * prêts à recevoir `@AppFunctionServiceEntryPoint` / `@AppFunctionDeclaration(isDescribedByKDoc = true)`
 * / `@AppFunctionSerializable(isDescribedByKDoc = true)` dès le passage de la chaîne de build
 * Docker à AGP 9.1+ / SDK 37 (décision à valider à l'étape C).
 *
 * Règle de sécurité inviolable : aucune AppFunction ne signe ni n'exécute d'ordre sans biométrie.
 */
data class ReponseOutilAppFunction(
    val statut: String,
    val contenu: String,
    val confirmationBiometriqueRequise: Boolean = false,
    val avertissementCriticite: String? = null,
)

class AdaptateurAppFunctions(private val catalogue: CatalogueOutilsFerme) {

    /**
     * Liste les agents IA actuellement en ligne sur le bus MQTT (lecture seule, sans empreinte).
     *
     * @param filtreHote Filtre optionnel sur le nom d'hôte ou d'agent.
     */
    suspend fun listerAgents(filtreHote: String? = null): ReponseOutilAppFunction =
        convertir(catalogue.executer(CatalogueOutilsFerme.OUTIL_LISTER_AGENTS, filtreHote?.let { mapOf("filtre_hote" to it) } ?: emptyMap()))

    /**
     * Liste les zones configurées dans la fédération, leurs liens (WAN/VPN), leur gouvernance et criticité.
     */
    suspend fun listerZones(): ReponseOutilAppFunction =
        convertir(catalogue.executer(CatalogueOutilsFerme.OUTIL_LISTER_ZONES, emptyMap()))

    /**
     * Lit les derniers messages reçus sur le bus en indiquant clairement les traversées inter-zones.
     *
     * @param limite Nombre maximal de messages à retourner (1 à 50).
     */
    suspend fun lireMessages(limite: Int = 10): ReponseOutilAppFunction =
        convertir(catalogue.executer(CatalogueOutilsFerme.OUTIL_LIRE_MESSAGES, mapOf("limite" to limite.toString())))

    /**
     * Envoie une question (donnée en lecture seule, jamais un ordre) à un agent sur une zone autorisée.
     *
     * @param destinataire Adresse `kind@host/instance` de l'agent.
     * @param question Texte de la question.
     * @param zoneCible Zone de destination (défaut : zone locale).
     */
    suspend fun interrogerAgent(destinataire: String, question: String, zoneCible: String? = null): ReponseOutilAppFunction =
        convertir(
            catalogue.executer(
                CatalogueOutilsFerme.OUTIL_INTERROGER_AGENT,
                buildMap {
                    put("destinataire", destinataire)
                    put("question", question)
                    zoneCible?.let { put("zone", it) }
                },
            )
        )

    /**
     * Interroge un outil de supervision en lecture seule (`*.get`, ex. Zabbix sur le bus).
     *
     * @param outil Nom de l'outil de lecture se terminant par `.get`.
     */
    suspend fun lireSupervision(outil: String): ReponseOutilAppFunction =
        convertir(catalogue.executer(CatalogueOutilsFerme.OUTIL_LIRE_SUPERVISION, mapOf("outil" to outil)))

    /**
     * Prépare un ordre pour le contrôleur attribué au téléphone. N'envoie jamais l'ordre automatiquement :
     * exige l'ouverture de la fenêtre biométrique dans l'application (puis validation du plan).
     *
     * @param destinataire Contrôleur cible (ex. `controleur@exemple-coord`).
     * @param texte Texte exact de l'ordre à soumettre à l'empreinte.
     * @param zoneCible Zone cible (défaut : ma zone).
     */
    suspend fun preparerOrdreBiometrique(
        destinataire: String,
        texte: String,
        zoneCible: String? = null,
    ): ReponseOutilAppFunction = convertir(
        catalogue.executer(
            CatalogueOutilsFerme.OUTIL_PREPARER_ORDRE,
            buildMap {
                put("destinataire", destinataire)
                put("texte", texte)
                zoneCible?.let { put("zone", it) }
            },
        )
    )

    private fun convertir(r: ResultatOutil): ReponseOutilAppFunction = when (r) {
        is ResultatOutil.SuccesLecture -> ReponseOutilAppFunction(
            statut = "OK",
            contenu = r.contenu,
        )
        is ResultatOutil.ConfirmationBiometriqueRequise -> ReponseOutilAppFunction(
            statut = "BIOMETRIE_REQUISE",
            contenu = "Confirmation biométrique obligatoire dans AgentBus pour ${r.demande.destinataire} (zone ${r.demande.zoneCible}) : ${r.demande.texteExact}",
            confirmationBiometriqueRequise = true,
            avertissementCriticite = r.demande.avertissementCriticite,
        )
        is ResultatOutil.Refuse -> ReponseOutilAppFunction(
            statut = "REFUSE",
            contenu = r.raison,
        )
    }
}
