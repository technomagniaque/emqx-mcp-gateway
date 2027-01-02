pragma Singleton

// Tous les textes de l'interface Qt, en français : le seul fichier à traduire.
import QtQuick

QtObject {
    readonly property string rejoindre: "Rejoindre"
    readonly property string accueil: "Accueil"
    readonly property string messages: "Messages"
    readonly property string reglages: "Réglages"
    readonly property string navigation: "Navigation"
    readonly property string retour: "Retour"
    readonly property string chargement: "Ouverture…"

    // --- Rejoindre
    readonly property string rejoindreTitre: "Rejoindre une zone"
    readonly property string rejoindreAide: "Votre administrateur vous donne un code QR. Scannez-le pour voir la zone avant de la rejoindre."
    readonly property string scanner: "Scanner le code"
    readonly property string sansQr: "Je n'ai pas de code QR"
    readonly property string adresse: "Adresse de la passerelle"
    readonly property string adresseExemple: "https://passerelle.exemple.org:8443"
    readonly property string code: "Code à 16 caractères"
    readonly property string codeExemple: "ABCD-EFGH-JKMN-PQRS"
    readonly property string verifierCode: "Vérifier le code"
    readonly property string lien: "Ou collez le lien d'invitation"
    readonly property string lienExemple: "https://…/join"
    readonly property string verifierLien: "Vérifier le lien"
    readonly property string verification: "Vérification de l'invitation auprès de la passerelle…"
    readonly property string inscription: "Inscription du téléphone en cours…"
    readonly property string apercuNote: "Rien n'est encore enregistré. Appuyez sur « Rejoindre » pour continuer."
    readonly property string invitationRefusee: "Invitation refusée"
    readonly property string inscriptionRefusee: "Inscription non terminée"
    readonly property string avertissement: "À vérifier"
    readonly property string zoneIllisible: "Zone enregistrée illisible"
    readonly property string zoneIllisibleAide: "Le fichier est conservé tel quel. L'ancienne interface permet de l'effacer et de recommencer."

    // --- Accueil
    readonly property string connexion: "Connexion"
    readonly property var etatsConnexion: ({
        connecte: "Connecté", en_cours: "Connexion en cours", coupe: "Coupé",
        sans_reseau: "Pas de réseau", revoque: "Accès retiré", sans_zone: "Aucune zone"
    })
    readonly property var aidesConnexion: ({
        connecte: "", en_cours: "Le téléphone cherche la passerelle.",
        coupe: "La passerelle ne répond pas. Un nouvel essai part tout seul.",
        sans_reseau: "La connexion reprendra avec le Wi-Fi ou les données mobiles.",
        revoque: "La passerelle refuse ce téléphone. Demandez une nouvelle invitation à votre administrateur.",
        sans_zone: "Rejoignez une zone pour commencer."
    })
    readonly property string agents: "Agents en ligne"
    readonly property var etatsAgents: ({
        recue: "", vide: "Aucun agent n'est en ligne.",
        non_recue: "Liste pas encore reçue.",
        non_permise: "Votre zone ne donne pas cette liste aux téléphones. Vous pouvez quand même écrire à vos agents."
    })
    readonly property string alerte: "Alerte"
    readonly property string attention: "Attention"
    function zoneDe(organisation) { return organisation === "" ? "" : "Organisation : " + organisation }
    function identite(nom) { return "Ce téléphone : " + nom }
    function passerelle(nom) { return "Passerelle : " + nom }

    // --- Messages
    readonly property string nouveauMessage: "Nouveau message"
    readonly property string aucunMessage: "Aucun message pour le moment."
    readonly property string aucuneZoneMessages: "Rejoignez une zone pour échanger des messages."
    readonly property string choisir: "À qui écrire ?"
    readonly property string votreMessage: "Votre message"
    readonly property string envoyer: "Envoyer"
    readonly property string nonEnvoye: "Message non envoyé"
    readonly property string reponseImpossible: "On ne peut pas répondre à cet expéditeur."
    readonly property var roles: ({
        controleur: "Contrôleur de votre groupe", en_ligne: "En ligne", correspondant: "Vous a déjà écrit"
    })
    readonly property var remises: ({
        en_attente: "en attente de remise", envoye: "envoyé", remis: "remis à la passerelle",
        refuse: "refusé", expire: "expiré sans confirmation"
    })
    function autreZone(nom) { return "Zone " + nom }
    function masques(n) { return n === 1 ? "1 message plus ancien n'est pas affiché." : n + " messages plus anciens ne sont pas affichés." }
    function moment(jour, heure) { return jour === "" ? heure : jour + ", " + heure }
    function deMoi(texte) { return "Vous : " + texte }

    // --- Réglages
    readonly property string cleOrdres: "Ma clé d'ordres"
    function cleOrdresEtat(libelle) { return "Clé " + libelle }
    readonly property string cleOrdresSansZone: "Disponible après avoir rejoint une zone"
    readonly property string licences: "Licences"
    readonly property string licencesAide: "Logiciels libres utilisés et code source"
    readonly property string ancienne: "Ancienne interface"
    readonly property string ancienneAide: "Signer un ordre, quitter la zone, réglages avancés"
    readonly property string version: "Version"

    // --- Licences
    readonly property string licenceApplication: "Cette application est un logiciel libre, sous licence GNU GPL version 3 ou ultérieure. Elle est fournie sans garantie."
    readonly property string licenceSource: "Code source : https://github.com/technomagniaque/emqx-mcp-gateway"
    readonly property string licenceTheme: "Interface basée sur le thème de Raye Linux, modifié. © 2026 techoraye, GPL-3.0 ou ultérieure.\nhttps://github.com/Raye-Linux/theme"
    readonly property string licenceIcones: "Icônes : techoraye, CC BY-SA 4.0, modifiées (styles retirés, une seule couleur).\nhttps://github.com/Raye-Linux/theme\nhttps://creativecommons.org/licenses/by-sa/4.0/deed.fr"
    readonly property string licenceQt: "Qt 6.12.1, © The Qt Company Ltd. et autres auteurs, LGPL-3.0, non modifié.\nhttps://download.qt.io/official_releases/qt/6.12/6.12.1/"
    readonly property string licencePolice: "Police Inter 4.1, © The Inter Project Authors, SIL Open Font License 1.1.\nhttps://github.com/rsms/inter"
}
