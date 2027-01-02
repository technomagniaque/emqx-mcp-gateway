// Tiré de qml/org/raye/ui/InfoBar.qml de https://github.com/Raye-Linux/theme (18a7a98).
// Copyright 2026 techoraye. GPL-3.0-or-later. Modifié en décembre 2026 : voir ORIGINE.md.
//
// Bandeau d'information dans une page. La gravité se lit au signe et au titre, pas seulement à la couleur.
import QtQuick
import QtQuick.Layouts
import QtQuick.Templates as T
import AgentBusQt

T.Control {
    id: bandeau

    // "information", "succes", "attention" ou "erreur"
    property string gravite: "information"
    property string titre
    property string message
    readonly property color couleurSigne: gravite === "succes" ? Theme.succes
                                        : gravite === "attention" ? Theme.attention
                                        : gravite === "erreur" ? Theme.erreur : Theme.texteAccent

    implicitWidth: Theme.px(280)
    implicitHeight: Math.max(Theme.zoneTactile, implicitContentHeight + topPadding + bottomPadding)
    padding: Theme.e4

    Accessible.role: Accessible.AlertMessage
    Accessible.name: message !== "" ? titre + ". " + message : titre
    Accessible.description: message

    contentItem: RowLayout {
        spacing: Theme.e3
        Rectangle {
            Layout.alignment: Qt.AlignTop
            Layout.preferredWidth: Math.max(Theme.px(20), signe.implicitHeight)
            Layout.preferredHeight: Layout.preferredWidth
            radius: width / 2
            color: Theme.carte
            border.width: Theme.px(2)
            border.color: bandeau.couleurSigne
            Texte {
                id: signe
                anchors.centerIn: parent
                text: bandeau.gravite === "succes" ? "✓" : bandeau.gravite === "information" ? "i" : "!"
                gras: true
                font.pixelSize: Theme.taillePetite
                color: bandeau.couleurSigne
                Accessible.ignored: true
            }
        }
        ColumnLayout {
            Layout.fillWidth: true
            spacing: Theme.e1
            Texte {
                Layout.fillWidth: true
                visible: text !== ""
                text: bandeau.titre
                gras: true
                Accessible.ignored: true
            }
            Texte {
                Layout.fillWidth: true
                visible: text !== ""
                text: bandeau.message
                Accessible.ignored: true
            }
        }
    }

    background: Rectangle {
        radius: Theme.coinControle
        color: Theme.carte
        border.width: Theme.trait1
        border.color: bandeau.couleurSigne
    }
}
