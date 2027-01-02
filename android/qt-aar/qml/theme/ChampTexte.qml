// Champ de saisie avec son étiquette toujours visible. Écrit pour ce projet.
import QtQuick
import QtQuick.Templates as T
import AgentBusQt

Column {
    id: champ

    property string etiquette
    property string exemple
    property alias text: saisie.text
    property alias inputMethodHints: saisie.inputMethodHints
    property alias maximumLength: saisie.maximumLength
    property alias saisie: saisie
    signal valide()

    spacing: Theme.e1

    Texte {
        width: parent.width
        text: champ.etiquette
        font.pixelSize: Theme.taillePetite
        secondaire: true
        Accessible.ignored: true
    }
    T.TextField {
        id: saisie
        width: parent.width
        implicitHeight: Math.max(Theme.zoneTactile, contentHeight + topPadding + bottomPadding)
        leftPadding: Theme.e3
        rightPadding: Theme.e3
        topPadding: Theme.e2
        bottomPadding: Theme.e2
        verticalAlignment: TextInput.AlignVCenter
        color: Theme.texte
        selectionColor: Theme.accent
        selectedTextColor: Theme.texteSurAccent
        font.family: Theme.police
        font.pixelSize: Theme.tailleCorps
        Accessible.role: Accessible.EditableText
        Accessible.name: champ.etiquette
        Accessible.description: champ.exemple
        onAccepted: champ.valide()

        Texte {
            anchors.fill: parent
            anchors.leftMargin: saisie.leftPadding
            anchors.rightMargin: saisie.rightPadding
            verticalAlignment: Text.AlignVCenter
            visible: saisie.text === "" && saisie.preeditText === ""
            text: champ.exemple
            color: Theme.texteInactif
            wrapMode: Text.NoWrap
            elide: Text.ElideRight
            Accessible.ignored: true
        }
        background: Rectangle {
            radius: Theme.coinControle
            color: Theme.champ
            border.width: saisie.activeFocus ? Theme.px(2) : Theme.trait1
            border.color: saisie.activeFocus ? Theme.texteAccent : Theme.traitChamp
        }
    }
}
