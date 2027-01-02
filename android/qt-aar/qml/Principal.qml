// Racine de l'interface Qt. Kotlin donne un état en JSON et reçoit des actions en JSON ; rien d'autre ne passe.
import QtQuick
import QtQuick.Window
import AgentBusQt

Rectangle {
    id: racine

    // --- donnés par Kotlin
    property string etatJson: ""
    property string brouillonInitial: ""
    property double densiteAndroid: 1.0
    // Augmenté par Kotlin à chaque geste de retour.
    property int demandeRetour: 0

    // --- reçus par Kotlin
    signal action(string json)
    signal brouillonModifie(string json)
    signal retourPossible(bool possible)

    readonly property var etatVide: ({
        v: 1, zone: { statut: "", nom: "", organisation: "", identite: "", controleur: "", criticite: "", erreur: "" },
        connexion: { code: "sans_zone", adresse: "", passerelle: "", chiffrement: "" },
        agents: { statut: "non_recue", liste: [] }, cleOrdres: { code: "", libelle: "" },
        invitation: { phase: "repos", titre: "", resume: "", avertissement: "", message: "", numero: 0 },
        conversations: [], destinataires: [], envoi: { numero: 0, reussi: false, refus: "" },
        alertes: [], application: { version: "" }, affichage: { sombre: false, echelleTexte: 1 }
    })
    property var etat: etatVide
    readonly property bool recu: etat.zone.statut !== ""
    readonly property bool inscrite: etat.zone.statut === "inscrite"
    property string page: ""
    readonly property bool peutReculer: (page === "messages" && messages.peutReculer)
                                        || (page === "reglages" && reglages.peutReculer)
                                        || (recu && page !== pageDepart)
    readonly property string pageDepart: inscrite ? "accueil" : "rejoindre"

    color: Theme.fond

    function demander(objet) {
        action(JSON.stringify(Object.assign({ v: 1 }, objet)))
    }

    function lireEtat() {
        let nouveau
        try {
            nouveau = JSON.parse(etatJson)
        } catch (e) {
            return
        }
        if (!nouveau || nouveau.v !== 1
                || !nouveau.zone || !nouveau.connexion || !nouveau.agents
                || !nouveau.cleOrdres || !nouveau.invitation || !nouveau.envoi
                || !nouveau.affichage || !nouveau.application
                || !Array.isArray(nouveau.conversations) || !Array.isArray(nouveau.destinataires)
                || !Array.isArray(nouveau.alertes))
            return
        const premier = !recu
        const etaitInscrite = inscrite
        Theme.sombre = nouveau.affichage.sombre
        Theme.echelleTexte = nouveau.affichage.echelleTexte
        etat = nouveau
        if (premier) {
            page = pageDepart
            reprendreBrouillon()
        } else if (inscrite !== etaitInscrite) {
            // Zone rejointe ou quittée : rien de l'ancienne ne reste ouvert.
            messages.ouvrir("")
            page = pageDepart
        }
    }

    function reprendreBrouillon() {
        let b
        try {
            b = JSON.parse(brouillonInitial)
        } catch (e) {
            return
        }
        if (!b || b.v !== 1 || typeof b.page !== "string"
                || typeof b.conversation !== "string" || typeof b.texte !== "string")
            return
        if (barre.entrees.some(e => e.nom === b.page))
            page = b.page
        if (inscrite && b.conversation !== "") {
            messages.ouvrir(b.conversation)
            messages.texte = b.texte
        }
    }

    function signalerBrouillon() {
        if (recu)
            brouillonModifie(JSON.stringify({ v: 1, page: page, conversation: messages.ouverte, texte: messages.texte.slice(0, 16000) }))
    }

    function reculer() {
        if (page === "messages" && messages.peutReculer)
            messages.reculer()
        else if (page === "reglages" && reglages.peutReculer)
            reglages.reculer()
        else
            page = pageDepart
    }

    onEtatJsonChanged: lireEtat()
    onDemandeRetourChanged: if (demandeRetour > 0 && peutReculer) reculer()
    onPeutReculerChanged: retourPossible(peutReculer)
    onPageChanged: {
        Qt.inputMethod.hide()
        signalerBrouillon()
    }

    Binding { target: Theme; property: "densiteAndroid"; value: racine.densiteAndroid }
    Binding { target: Theme; property: "ratioQt"; value: racine.Screen.devicePixelRatio }

    Texte {
        anchors.centerIn: parent
        visible: !racine.recu
        text: Textes.chargement
        secondaire: true
    }

    Item {
        anchors.left: parent.left
        anchors.right: parent.right
        anchors.top: parent.top
        anchors.bottom: barre.visible ? barre.top : parent.bottom
        visible: racine.recu

        EcranRejoindre {
            anchors.fill: parent
            visible: racine.page === "rejoindre"
            etat: racine.etat
            onDemande: action => racine.demander(action)
        }
        EcranAccueil {
            anchors.fill: parent
            visible: racine.page === "accueil"
            etat: racine.etat
        }
        EcranMessages {
            id: messages
            anchors.fill: parent
            visible: racine.page === "messages"
            etat: racine.etat
            onDemande: action => racine.demander(action)
            onOuverteChanged: racine.signalerBrouillon()
            onTexteChanged: racine.signalerBrouillon()
        }
        EcranReglages {
            id: reglages
            anchors.fill: parent
            visible: racine.page === "reglages"
            etat: racine.etat
            onDemande: action => racine.demander(action)
        }
    }

    BarreBas {
        id: barre
        anchors.left: parent.left
        anchors.right: parent.right
        anchors.bottom: parent.bottom
        // Clavier ouvert sur un petit écran : la place va au champ de saisie.
        visible: racine.recu && !(Qt.inputMethod.visible && racine.height < Theme.px(480))
        page: racine.page
        entrees: (racine.inscrite ? [] : [{ nom: "rejoindre", titre: Textes.rejoindre, icone: "lien" }]).concat([
            { nom: "accueil", titre: Textes.accueil, icone: "maison" },
            { nom: "messages", titre: Textes.messages, icone: "message" },
            { nom: "reglages", titre: Textes.reglages, icone: "reglages" }
        ])
        onChoisie: nom => racine.page = nom
    }
}
