// Navigation en bas de l'écran. L'entrée choisie se voit au repère et à la graisse, pas seulement à la couleur.
import QtQuick
import QtQuick.Layouts
import QtQuick.Templates as T
import AgentBusQt

Rectangle {
    id: barre
    objectName: "barreBas"

    property string page
    property var entrees: []
    signal choisie(string nom)

    implicitHeight: rangee.implicitHeight
    color: Theme.carte
    Accessible.role: Accessible.PageTabList
    Accessible.name: Textes.navigation

    Rectangle {
        width: parent.width
        height: Theme.trait1
        color: Theme.trait
    }
    RowLayout {
        id: rangee
        anchors.left: parent.left
        anchors.right: parent.right
        spacing: 0
        Repeater {
            model: barre.entrees
            delegate: T.AbstractButton {
                id: entree
                required property var modelData
                readonly property bool actif: modelData.nom === barre.page

                objectName: "onglet-" + modelData.nom
                Layout.fillWidth: true
                Layout.fillHeight: true
                Layout.preferredWidth: 1
                implicitHeight: Math.max(Theme.px(64), implicitContentHeight + topPadding + bottomPadding)
                topPadding: Theme.e2
                bottomPadding: Theme.e2
                focusPolicy: Qt.StrongFocus
                Accessible.role: Accessible.PageTab
                Accessible.name: modelData.titre
                Accessible.selected: actif
                Accessible.onPressAction: entree.clicked()
                onClicked: barre.choisie(modelData.nom)

                contentItem: Column {
                    spacing: Theme.e1
                    // Place toujours gardée : sans cela, Column l'oublie et l'entrée change de hauteur.
                    Item {
                        width: parent.width
                        height: repere.height
                        Repere {
                            id: repere
                            anchors.horizontalCenter: parent.horizontalCenter
                            actif: entree.actif
                        }
                    }
                    Icone {
                        anchors.horizontalCenter: parent.horizontalCenter
                        nom: entree.modelData.icone
                        color: entree.actif ? Theme.texteAccent : Theme.texteSecondaire
                    }
                    Texte {
                        width: parent.width
                        horizontalAlignment: Text.AlignHCenter
                        text: entree.modelData.titre
                        gras: entree.actif
                        color: entree.actif ? Theme.texteAccent : Theme.texteSecondaire
                        // Quatre mots tiennent sur 320 dp : ils grandissent un peu, tous pareil, sans être coupés.
                        font.pixelSize: Math.min(Theme.taillePetite, Theme.px(16))
                        minimumPixelSize: Theme.px(10)
                        fontSizeMode: Text.HorizontalFit
                        wrapMode: Text.NoWrap
                        Accessible.ignored: true
                    }
                }
                background: Rectangle {
                    color: entree.down ? Theme.cartePressee : Theme.transparent
                    AnneauFocus { cible: entree; anchors.margins: Theme.px(2) }
                }
            }
        }
    }
}
