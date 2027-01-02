// Tiré de qml/org/raye/ui/Switch.qml de https://github.com/Raye-Linux/theme (18a7a98).
// Copyright 2026 techoraye. GPL-3.0-or-later. Modifié en décembre 2026 : voir ORIGINE.md.
//
// Interrupteur : piste de 40 × 20 dans une zone tactile de 48 dp.
// Statut : composant conservé prêt pour les réglages futurs, inutilisé dans les quatre écrans actuels.
import QtQuick
import QtQuick.Templates as T
import AgentBusQt

T.Switch {
    id: controle

    implicitWidth: Math.max(Theme.zoneTactile, implicitIndicatorWidth + leftPadding + rightPadding)
    implicitHeight: Math.max(Theme.zoneTactile, implicitIndicatorHeight + topPadding + bottomPadding)
    focusPolicy: Qt.StrongFocus

    Accessible.role: Accessible.CheckBox
    Accessible.name: text
    Accessible.checkable: true
    Accessible.checked: checked
    Accessible.onToggleAction: controle.toggle()
    Accessible.onPressAction: controle.toggle()

    indicator: Rectangle {
        id: piste
        implicitWidth: Theme.px(40)
        implicitHeight: Theme.px(20)
        x: controle.leftPadding + (controle.availableWidth - width) / 2
        y: controle.topPadding + (controle.availableHeight - height) / 2
        radius: height / 2
        color: controle.checked ? (controle.enabled ? Theme.accent : Theme.accentInactif) : Theme.champ
        border.width: controle.checked ? 0 : Theme.trait1
        border.color: Theme.traitChamp

        Rectangle {
            readonly property real ecart: (piste.height - height) / 2
            width: Theme.px(controle.down ? 17 : 12)
            height: Theme.px(controle.down ? 14 : 12)
            radius: height / 2
            y: ecart
            x: controle.checked ? piste.width - width - ecart : ecart
            color: controle.checked ? Theme.texteSurAccent : Theme.texteSecondaire
            Behavior on x { NumberAnimation { duration: Theme.dureeCourte } }
        }
        AnneauFocus { cible: controle; rayon: piste.radius }
    }
}
