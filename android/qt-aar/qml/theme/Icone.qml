// Une icône à une seule couleur, celle du texte voisin.
import QtQuick
import QtQuick.Controls.impl
import AgentBusQt

IconImage {
    property string nom
    property real taille: Theme.px(24)

    source: nom === "" ? "" : Qt.resolvedUrl("icones/" + nom + ".svg")
    width: taille
    height: taille
    sourceSize: Qt.size(taille, taille)
    color: Theme.texte
    Accessible.ignored: true
}
