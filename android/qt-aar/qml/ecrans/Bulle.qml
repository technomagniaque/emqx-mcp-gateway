// Un message : à droite s'il vient de ce téléphone, à gauche sinon.
import QtQuick
import AgentBusQt

Item {
    id: bulle

    property var message
    readonly property string bas: Textes.moment(message.jour, message.heure)
                                  + (message.deMoi ? " · " + (Textes.remises[message.remise] || message.remise) : "")

    implicitHeight: fond.height + Theme.e2
    Accessible.role: Accessible.StaticText
    Accessible.name: (message.deMoi ? Textes.deMoi(message.texte) : message.texte) + ". " + bas
                     + (message.mention !== "" ? ". " + message.mention : "")

    Rectangle {
        id: fond
        readonly property real largeurMax: Math.min(bulle.width * 0.88, Theme.largeurLecture)
        anchors.right: bulle.message.deMoi ? parent.right : undefined
        anchors.left: bulle.message.deMoi ? undefined : parent.left
        width: Math.min(largeurMax, Math.max(mesure.implicitWidth, pied.implicitWidth, mention.visible ? mention.implicitWidth : 0) + 2 * Theme.e3 + 1)
        height: colonne.height + 2 * Theme.e2
        radius: Theme.coinCarte
        color: bulle.message.deMoi ? Theme.accent : Theme.carte
        border.width: bulle.message.deMoi ? 0 : Theme.trait1
        border.color: Theme.trait

        // Largeur naturelle du texte, sans retour à la ligne.
        Texte {
            id: mesure
            visible: false
            text: bulle.message.texte.slice(0, 400)
            wrapMode: Text.NoWrap
        }
        Column {
            id: colonne
            x: Theme.e3
            y: Theme.e2
            width: parent.width - 2 * Theme.e3
            spacing: Theme.e1
            Texte {
                objectName: "texteBulle"
                width: parent.width
                text: bulle.message.texte
                wrapMode: Text.WrapAtWordBoundaryOrAnywhere
                color: bulle.message.deMoi ? Theme.texteSurAccent : Theme.texte
                Accessible.ignored: true
            }
            Texte {
                id: mention
                width: parent.width
                visible: text !== ""
                text: bulle.message.mention
                wrapMode: Text.WrapAtWordBoundaryOrAnywhere
                font.pixelSize: Theme.taillePetite
                secondaire: true
                Accessible.ignored: true
            }
            Texte {
                id: pied
                width: parent.width
                text: bulle.bas
                font.pixelSize: Theme.taillePetite
                color: bulle.message.deMoi ? Theme.texteSurAccent : Theme.texteSecondaire
                Accessible.ignored: true
            }
        }
    }
}
