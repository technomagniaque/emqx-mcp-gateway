// Tiré de qml/org/raye/ui/Card.qml de https://github.com/Raye-Linux/theme (18a7a98).
// Copyright 2026 techoraye. GPL-3.0-or-later. Modifié en décembre 2026 : voir ORIGINE.md.
//
// Une carte : couleur de carte sur le fond, trait fin, coins de 8 et marge de 16.
import QtQuick
import QtQuick.Templates as T
import AgentBusQt

T.Frame {
    id: carte

    padding: Theme.e4
    implicitWidth: Math.max(implicitBackgroundWidth + leftInset + rightInset,
                            implicitContentWidth + leftPadding + rightPadding)
    implicitHeight: Math.max(implicitBackgroundHeight + topInset + bottomInset,
                             implicitContentHeight + topPadding + bottomPadding)

    background: Rectangle {
        radius: Theme.coinCarte
        color: Theme.carte
        border.width: Theme.trait1
        border.color: Theme.trait
    }
}
