// Titre d'une page secondaire, avec le bouton de retour.
import QtQuick
import QtQuick.Layouts
import AgentBusQt

RowLayout {
    id: entete

    property string titre
    signal retour()

    spacing: Theme.e2

    Bouton {
        objectName: "retour"
        principal: false
        icone: "precedent"
        leftPadding: Theme.e3
        rightPadding: Theme.e3
        Accessible.name: Textes.retour
        onClicked: entete.retour()
    }
    Texte {
        Layout.fillWidth: true
        text: entete.titre
        gras: true
        font.pixelSize: Theme.tailleSousTitre
        maximumLineCount: 3
        elide: Text.ElideRight
        Accessible.role: Accessible.Heading
    }
}
