import QtQuick
import QtQuick.Layouts
import QtQuick.Templates as T
import AgentBusQt

Item {
    id: ecran

    property var etat
    // Conversation ouverte, « » pour la liste.
    property string ouverte: ""
    property bool choix: false
    property alias texte: saisie.text
    property int numeroEnvoye: -1
    readonly property bool peutReculer: ouverte !== "" || choix
    readonly property bool inscrite: etat.zone.statut === "inscrite"
    readonly property var conversation: etat.conversations.find(c => c.cle === ouverte) || null
    readonly property bool joignable: etat.destinataires.some(d => d.cle === ouverte)
    signal demande(var action)

    function ouvrir(cle) {
        // Un brouillon appartient à une conversation : il ne part jamais vers un autre destinataire.
        if (cle !== ouverte)
            saisie.text = ""
        numeroEnvoye = -1
        choix = false
        ouverte = cle
    }
    function reculer() {
        if (choix)
            choix = false
        else
            ouvrir("")
    }
    function envoyer() {
        if (!joignable || saisie.text.trim() === "" || numeroEnvoye === etat.envoi.numero)
            return
        numeroEnvoye = etat.envoi.numero
        demande({ action: "envoyer_message", destinataire: ouverte, texte: saisie.text, numero: numeroEnvoye })
    }

    onEtatChanged: {
        if (numeroEnvoye >= 0 && etat.envoi.numero > numeroEnvoye && etat.envoi.reussi) {
            saisie.text = ""
            numeroEnvoye = -1
        }
    }
    onConversationChanged: fil.actualiser()

    // --- liste des conversations
    PageDefilante {
        anchors.fill: parent
        visible: ecran.ouverte === "" && !ecran.choix

        Texte {
            width: parent.width
            text: Textes.messages
            gras: true
            font.pixelSize: Theme.tailleTitre
            Accessible.role: Accessible.Heading
        }
        Bouton {
            objectName: "nouveau"
            width: parent.width
            visible: ecran.inscrite
            icone: "message"
            text: Textes.nouveauMessage
            onClicked: ecran.choix = true
        }
        Texte {
            objectName: "listeVide"
            width: parent.width
            visible: ecran.etat.conversations.length === 0
            text: ecran.inscrite ? Textes.aucunMessage : Textes.aucuneZoneMessages
            secondaire: true
        }
        Repeater {
            model: ecran.etat.conversations
            delegate: LigneReglage {
                required property var modelData
                width: parent.width
                ouvrable: true
                titre: modelData.cle
                description: Textes.moment(modelData.jour, modelData.heure) + " · " + modelData.apercu
                onClicked: ecran.ouvrir(modelData.cle)
            }
        }
    }

    // --- choix du destinataire
    PageDefilante {
        anchors.fill: parent
        visible: ecran.choix

        EnTete {
            width: parent.width
            titre: Textes.choisir
            onRetour: ecran.reculer()
        }
        Repeater {
            model: ecran.choix ? ecran.etat.destinataires : []
            delegate: LigneReglage {
                required property var modelData
                objectName: "destinataire"
                width: parent.width
                ouvrable: true
                titre: modelData.cle
                description: Textes.roles[modelData.role] || ""
                onClicked: ecran.ouvrir(modelData.cle)
            }
        }
    }

    // --- une conversation
    ColumnLayout {
        anchors.fill: parent
        visible: ecran.ouverte !== "" && !ecran.choix
        spacing: 0

        EnTete {
            Layout.fillWidth: true
            Layout.margins: Theme.e2
            titre: ecran.ouverte
            onRetour: ecran.reculer()
        }
        ListView {
            id: fil
            objectName: "fil"

            property string empreinte: ""
            // Du plus récent au plus ancien : la liste s'ancre en bas, près du champ de saisie.
            function actualiser() {
                const messages = ecran.conversation ? ecran.conversation.messages : []
                const nouvelle = ecran.ouverte + JSON.stringify(messages)
                if (nouvelle === empreinte)
                    return
                empreinte = nouvelle
                model = messages.slice().reverse()
            }

            Layout.fillWidth: true
            Layout.fillHeight: true
            Layout.leftMargin: Theme.e4
            Layout.rightMargin: Theme.e4
            clip: true
            verticalLayoutDirection: ListView.BottomToTop
            boundsBehavior: Flickable.StopAtBounds
            Accessible.role: Accessible.List
            Accessible.name: Textes.messages
            model: []
            delegate: Bulle {
                required property var modelData
                width: ListView.view.width
                message: modelData
            }
            footer: Texte {
                width: fil.width
                visible: ecran.conversation !== null && ecran.conversation.masques > 0
                height: visible ? implicitHeight + Theme.e4 : 0
                text: visible ? Textes.masques(ecran.conversation.masques) : ""
                secondaire: true
                font.pixelSize: Theme.taillePetite
                horizontalAlignment: Text.AlignHCenter
            }
        }
        Bandeau {
            objectName: "refusEnvoi"
            Layout.fillWidth: true
            Layout.margins: Theme.e2
            visible: ecran.numeroEnvoye >= 0 && ecran.etat.envoi.numero > ecran.numeroEnvoye && ecran.etat.envoi.refus !== ""
            gravite: "erreur"
            titre: Textes.nonEnvoye
            message: ecran.etat.envoi.refus
        }
        Texte {
            Layout.fillWidth: true
            Layout.margins: Theme.e4
            visible: !ecran.joignable
            text: Textes.reponseImpossible
            secondaire: true
        }
        RowLayout {
            Layout.fillWidth: true
            Layout.margins: Theme.e2
            visible: ecran.joignable
            spacing: Theme.e2

            Rectangle {
                Layout.fillWidth: true
                // Au plus quatre lignes environ, puis le champ défile.
                Layout.preferredHeight: Math.min(Math.max(Theme.zoneTactile, saisie.implicitHeight),
                                                 Math.max(Theme.zoneTactile, Math.min(ecran.height * 0.4, Theme.tailleCorps * 6)))
                radius: Theme.coinControle
                color: Theme.champ
                border.width: saisie.activeFocus ? Theme.px(2) : Theme.trait1
                border.color: saisie.activeFocus ? Theme.texteAccent : Theme.traitChamp

                Flickable {
                    anchors.fill: parent
                    clip: true
                    boundsBehavior: Flickable.StopAtBounds
                    T.TextArea.flickable: T.TextArea {
                        id: saisie
                        objectName: "saisie"
                        implicitHeight: contentHeight + topPadding + bottomPadding
                        leftPadding: Theme.e3
                        rightPadding: Theme.e3
                        topPadding: Theme.e3
                        bottomPadding: Theme.e3
                        textFormat: TextEdit.PlainText
                        wrapMode: TextEdit.Wrap
                        color: Theme.texte
                        selectionColor: Theme.accent
                        selectedTextColor: Theme.texteSurAccent
                        font.family: Theme.police
                        font.pixelSize: Theme.tailleCorps
                        Accessible.role: Accessible.EditableText
                        Accessible.name: Textes.votreMessage

                        Texte {
                            x: saisie.leftPadding
                            y: saisie.topPadding
                            width: saisie.width - saisie.leftPadding - saisie.rightPadding
                            visible: saisie.text === "" && saisie.preeditText === ""
                            text: Textes.votreMessage
                            color: Theme.texteInactif
                            wrapMode: Text.NoWrap
                            elide: Text.ElideRight
                            Accessible.ignored: true
                        }
                    }
                }
            }
            Bouton {
                objectName: "envoyer"
                Layout.alignment: Qt.AlignBottom
                icone: "envoyer"
                leftPadding: Theme.e3
                rightPadding: Theme.e3
                Accessible.name: Textes.envoyer
                enabled: (saisie.text.trim() !== "" || saisie.preeditText.trim() !== "")
                         && (saisie.text.length + saisie.preeditText.length) <= 16000
                onClicked: {
                    // Valide le mot encore souligné par le clavier avant de lire le texte.
                    Qt.inputMethod.commit()
                    ecran.envoyer()
                }
            }
        }
    }
}
