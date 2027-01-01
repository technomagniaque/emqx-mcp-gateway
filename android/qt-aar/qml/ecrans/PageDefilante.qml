// Page qui défile, centrée sur grand écran, et qui garde le champ en cours visible quand le clavier monte.
import QtQuick
import AgentBusQt

Flickable {
    id: page

    default property alias contenu: colonne.data

    contentWidth: width
    contentHeight: colonne.height + 2 * Theme.e4
    boundsBehavior: Flickable.StopAtBounds
    clip: true

    function montrer(element) {
        if (!element)
            return
        let parent = element
        while (parent && parent !== colonne)
            parent = parent.parent
        if (!parent)
            return
        const haut = element.mapToItem(page.contentItem, 0, 0).y - Theme.e6
        const bas = haut + element.height + 2 * Theme.e6
        if (haut < contentY)
            contentY = Math.max(0, haut)
        else if (bas > contentY + height)
            contentY = Math.max(0, Math.min(haut, bas - height))
    }

    function suivreChamp() { montrer(page.Window.activeFocusItem) }

    onHeightChanged: Qt.callLater(suivreChamp)
    Connections {
        target: page.Window.window
        function onActiveFocusItemChanged() { Qt.callLater(page.suivreChamp) }
    }

    Column {
        id: colonne
        width: Math.min(page.width - 2 * Theme.e4, Theme.largeurLecture)
        x: (page.width - width) / 2
        y: Theme.e4
        spacing: Theme.e4
    }
}
