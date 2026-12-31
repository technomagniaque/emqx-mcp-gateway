// Tiré de qml/org/raye/ui/Pill.qml de https://github.com/Raye-Linux/theme (18a7a98).
// Copyright 2026 techoraye. GPL-3.0-or-later. Modifié en décembre 2026 : voir ORIGINE.md.
//
// Repère de l'élément choisi dans la barre du bas : horizontal ici, vertical dans l'original.
import QtQuick
import AgentBusQt

Rectangle {
    property bool actif: true

    width: actif ? Theme.px(24) : 0
    height: Theme.px(3)
    radius: height / 2
    color: Theme.accent
    opacity: actif ? 1 : 0
    Accessible.ignored: true

    Behavior on width { NumberAnimation { duration: Theme.dureeCourte } }
}
