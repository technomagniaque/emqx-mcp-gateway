// Tiré de qml/org/raye/ui/AccentButton.qml de https://github.com/Raye-Linux/theme (18a7a98).
// Copyright 2026 techoraye. GPL-3.0-or-later. Modifié en décembre 2026 : voir ORIGINE.md.
//
// Bouton d'au moins 48 dp de haut. principal : fond d'accent ; sinon fond de champ et trait.
import QtQuick
import QtQuick.Templates as T
import AgentBusQt

T.Button {
    id: controle

    property bool principal: true
    property string icone
    readonly property color couleurTexte: !enabled ? (principal ? Theme.texteSurAccentInactif : Theme.texteInactif)
                                        : principal ? Theme.texteSurAccent : Theme.texte

    implicitWidth: Math.max(Theme.zoneTactile, implicitContentWidth + leftPadding + rightPadding)
    implicitHeight: Math.max(Theme.zoneTactile, implicitContentHeight + topPadding + bottomPadding)
    leftPadding: Theme.e4
    rightPadding: Theme.e4
    topPadding: Theme.e2
    bottomPadding: Theme.e2
    spacing: Theme.e2
    focusPolicy: Qt.StrongFocus

    Accessible.role: Accessible.Button
    Accessible.name: text
    Accessible.onPressAction: controle.clicked()
    Keys.onReturnPressed: event => { controle.clicked(); event.accepted = true }
    Keys.onEnterPressed: event => { controle.clicked(); event.accepted = true }

    contentItem: Item {
        implicitWidth: rangee.implicitWidth
        implicitHeight: rangee.implicitHeight
        Row {
            id: rangee
            anchors.centerIn: parent
            spacing: controle.text !== "" ? controle.spacing : 0
            Icone {
                id: dessin
                anchors.verticalCenter: parent.verticalCenter
                visible: controle.icone !== ""
                nom: controle.icone
                color: controle.couleurTexte
            }
            Texte {
                anchors.verticalCenter: parent.verticalCenter
                visible: text !== ""
                width: Math.min(implicitWidth, controle.availableWidth - (dessin.visible ? dessin.width + rangee.spacing : 0))
                text: controle.text
                gras: true
                color: controle.couleurTexte
                horizontalAlignment: Text.AlignHCenter
                Accessible.ignored: true
            }
        }
    }

    background: Rectangle {
        radius: Theme.coinControle
        color: controle.principal
               ? (!controle.enabled ? Theme.accentInactif : controle.down ? Theme.accentPresse : Theme.accent)
               : (!controle.enabled ? Theme.champInactif : controle.down ? Theme.champPresse : Theme.champ)
        border.width: controle.principal ? 0 : Theme.trait1
        border.color: Theme.trait
        AnneauFocus { cible: controle }
    }
}
