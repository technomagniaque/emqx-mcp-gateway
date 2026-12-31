// Tiré de qml/org/raye/ui/FocusRing.qml de https://github.com/Raye-Linux/theme (18a7a98).
// Copyright 2026 techoraye. GPL-3.0-or-later. Modifié en décembre 2026 : voir ORIGINE.md.
//
// Contour du contrôle choisi au clavier ; jamais montré après un appui du doigt.
import QtQuick
import AgentBusQt

Rectangle {
    id: anneau

    property Item cible: parent
    property real rayon: Theme.coinControle
    readonly property real ecart: Theme.px(3)

    anchors.fill: parent
    anchors.margins: -ecart
    visible: cible ? cible.visualFocus === true : false
    z: 100
    radius: rayon + ecart
    color: Theme.transparent
    border.width: Theme.px(2)
    border.color: Theme.texte
    Accessible.ignored: true
}
