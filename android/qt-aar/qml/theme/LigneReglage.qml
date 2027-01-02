// Tiré de qml/org/raye/ui/SettingsCard.qml de https://github.com/Raye-Linux/theme (18a7a98).
// Copyright 2026 techoraye. GPL-3.0-or-later. Modifié en décembre 2026 : voir ORIGINE.md.
//
// Ligne de réglage : icône, titre, description, et à droite ce que la ligne commande.
// ouvrable : toute la ligne est un bouton et montre un chevron.
import QtQuick
import QtQuick.Layouts
import QtQuick.Templates as T
import AgentBusQt

T.AbstractButton {
    id: ligne

    property string titre
    property string description
    property string icone
    property bool ouvrable: false
    default property alias commande: zoneCommande.data

    implicitWidth: Theme.px(280)
    implicitHeight: Math.max(Theme.px(description !== "" ? 68 : 56), implicitContentHeight + topPadding + bottomPadding)
    leftPadding: Theme.e4
    rightPadding: Theme.e4
    topPadding: Theme.e3
    bottomPadding: Theme.e3
    focusPolicy: ouvrable ? Qt.StrongFocus : Qt.NoFocus

    Accessible.role: ouvrable ? Accessible.Button : Accessible.StaticText
    Accessible.name: description !== "" ? titre + ", " + description : titre
    Accessible.description: description
    Accessible.onPressAction: if (ouvrable) ligne.clicked()
    Keys.onReturnPressed: event => { if (ligne.ouvrable) ligne.clicked(); event.accepted = ligne.ouvrable }
    Keys.onEnterPressed: event => { if (ligne.ouvrable) ligne.clicked(); event.accepted = ligne.ouvrable }

    contentItem: RowLayout {
        spacing: Theme.e4
        Icone {
            visible: ligne.icone !== ""
            nom: ligne.icone
            Layout.preferredWidth: taille
            Layout.preferredHeight: taille
        }
        ColumnLayout {
            Layout.fillWidth: true
            spacing: Theme.e1
            Texte {
                Layout.fillWidth: true
                text: ligne.titre
                Accessible.ignored: true
            }
            Texte {
                Layout.fillWidth: true
                visible: text !== ""
                text: ligne.description
                secondaire: true
                font.pixelSize: Theme.taillePetite
                Accessible.ignored: true
            }
        }
        Row {
            id: zoneCommande
            visible: children.length > 0
        }
        Icone {
            visible: ligne.ouvrable
            nom: "suivant"
            color: Theme.texteSecondaire
            Layout.preferredWidth: taille
            Layout.preferredHeight: taille
        }
    }

    background: Rectangle {
        radius: Theme.coinCarte
        color: ligne.ouvrable && ligne.down ? Theme.cartePressee : Theme.carte
        border.width: Theme.trait1
        border.color: Theme.trait
        AnneauFocus { cible: ligne; rayon: Theme.coinCarte }
    }
}
