import QtQuick
import QtQuick.Controls.Basic
import QtQuick.Layouts

Rectangle {
    id: root

    property string nomApplication: "AgentBus Qt"
    property string valeurKotlin: ""
    property string etatRetour: ""
    property bool modeSombre: true

    signal boutonAppuye()

    readonly property color couleurFond: modeSombre ? "#141318" : "#F5F4F7"
    readonly property color couleurCarte: modeSombre ? "#212026" : "#FFFFFF"
    readonly property color couleurTexte: modeSombre ? "#F1F0F4" : "#17151C"
    readonly property color couleurTexteSecondaire: modeSombre ? "#B5B3BC" : "#54525B"
    readonly property color couleurAccent: "#7B3CFF"

    color: couleurFond

    ColumnLayout {
        anchors.fill: parent
        anchors.margins: 20
        spacing: 16

        Rectangle {
            Layout.fillWidth: true
            implicitHeight: contenuCarte.implicitHeight + 32
            radius: 8
            color: root.couleurCarte

            ColumnLayout {
                id: contenuCarte
                anchors.fill: parent
                anchors.margins: 16
                spacing: 12

                Label {
                    Layout.fillWidth: true
                    text: root.nomApplication
                    textFormat: Text.PlainText
                    color: root.couleurTexte
                    font.pixelSize: 22
                    font.bold: true
                    wrapMode: Text.Wrap
                }

                Label {
                    Layout.fillWidth: true
                    text: root.valeurKotlin
                    textFormat: Text.PlainText
                    color: root.couleurTexteSecondaire
                    font.pixelSize: 16
                    wrapMode: Text.Wrap
                }

                Button {
                    id: boutonAction
                    Layout.fillWidth: true
                    implicitHeight: 48
                    text: "Envoyer un retour vers Kotlin"
                    onClicked: root.boutonAppuye()

                    background: Rectangle {
                        radius: 4
                        color: boutonAction.pressed ? "#6A2FE6" : root.couleurAccent
                    }

                    contentItem: Text {
                        text: boutonAction.text
                        textFormat: Text.PlainText
                        color: "#FFFFFF"
                        font.pixelSize: 16
                        font.bold: true
                        horizontalAlignment: Text.AlignHCenter
                        verticalAlignment: Text.AlignVCenter
                        elide: Text.ElideRight
                    }
                }

                Label {
                    Layout.fillWidth: true
                    visible: root.etatRetour.length > 0
                    text: root.etatRetour
                    textFormat: Text.PlainText
                    color: root.couleurTexte
                    font.pixelSize: 15
                    wrapMode: Text.Wrap
                }
            }
        }

        Item {
            Layout.fillHeight: true
        }
    }
}
