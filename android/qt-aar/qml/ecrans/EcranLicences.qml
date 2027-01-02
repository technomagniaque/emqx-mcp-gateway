import QtQuick
import AgentBusQt
import "../licences/textes.js" as Licences

ListView {
    id: ecran

    signal retour()

    // Un paragraphe par élément : le texte complet des licences reste fluide.
    readonly property var paragraphes: {
        if (!visible)
            return []
        const tout = [Textes.licenceApplication, Textes.licenceSource, Textes.licenceTheme, Textes.licenceIcones,
                      Textes.licenceQt, Textes.licencePolice].map(t => ({ titre: false, texte: t }))
        for (const l of Licences.licences) {
            tout.push({ titre: true, texte: l.titre })
            for (const p of l.texte.split(/\n\s*\n/))
                // Lignes coupées à 80 caractères dans le fichier : rejointes pour suivre la largeur de l'écran.
                tout.push({ titre: false, texte: p.replace(/ *\n(?=\S)/g, " ").trim() })
        }
        return tout
    }

    model: paragraphes
    clip: true
    boundsBehavior: Flickable.StopAtBounds
    topMargin: Theme.e4
    bottomMargin: Theme.e4
    spacing: Theme.e3

    header: EnTete {
        width: ecran.width
        titre: Textes.licences
        onRetour: ecran.retour()
    }
    delegate: Texte {
        required property var modelData
        width: ecran.width
        text: modelData.texte
        gras: modelData.titre
        font.pixelSize: modelData.titre ? Theme.tailleSousTitre : Theme.taillePetite
        wrapMode: Text.WrapAtWordBoundaryOrAnywhere
        Accessible.role: modelData.titre ? Accessible.Heading : Accessible.StaticText
    }
}
