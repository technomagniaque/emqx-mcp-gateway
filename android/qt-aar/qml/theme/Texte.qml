// Tout texte affiché passe par ici : texte brut seulement, jamais de balises interprétées.
import QtQuick
import AgentBusQt

Text {
    property bool secondaire: false
    property bool gras: false

    textFormat: Text.PlainText
    color: secondaire ? Theme.texteSecondaire : Theme.texte
    font.family: Theme.police
    font.pixelSize: Theme.tailleCorps
    font.weight: gras ? Font.DemiBold : Font.Normal
    wrapMode: Text.Wrap
    Accessible.role: Accessible.StaticText
    Accessible.name: text
}
