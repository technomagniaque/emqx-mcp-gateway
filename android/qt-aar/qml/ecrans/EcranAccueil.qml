import QtQuick
import QtQuick.Layouts
import AgentBusQt

PageDefilante {
    id: ecran

    property var etat
    readonly property string code: etat.connexion.code
    readonly property color couleurEtat: code === "connecte" ? Theme.succes
                                       : code === "en_cours" || code === "sans_reseau" ? Theme.attention
                                       : code === "sans_zone" ? Theme.texteSecondaire : Theme.erreur

    Texte {
        width: parent.width
        text: ecran.etat.zone.nom !== "" ? ecran.etat.zone.nom : Textes.accueil
        gras: true
        font.pixelSize: Theme.tailleTitre
        Accessible.role: Accessible.Heading
    }
    Carte {
        width: parent.width
        contentItem: Column {
            spacing: Theme.e2
            Texte {
                width: parent.width
                text: Textes.connexion
                secondaire: true
                font.pixelSize: Theme.taillePetite
                Accessible.role: Accessible.Heading
            }
            RowLayout {
                width: parent.width
                spacing: Theme.e3
                Rectangle {
                    Layout.preferredWidth: Theme.px(14)
                    Layout.preferredHeight: Theme.px(14)
                    radius: width / 2
                    // Plein quand la connexion est établie, creux sinon.
                    color: ecran.code === "connecte" ? ecran.couleurEtat : Theme.transparent
                    border.width: Theme.px(3)
                    border.color: ecran.couleurEtat
                    Accessible.ignored: true
                }
                Texte {
                    objectName: "etatConnexion"
                    Layout.fillWidth: true
                    text: Textes.etatsConnexion[ecran.code] || ecran.code
                    gras: true
                    font.pixelSize: Theme.tailleSousTitre
                    color: ecran.couleurEtat
                }
            }
            Texte {
                width: parent.width
                visible: text !== ""
                text: Textes.aidesConnexion[ecran.code] || ""
            }
            Texte {
                width: parent.width
                visible: ecran.etat.zone.organisation !== ""
                text: Textes.zoneDe(ecran.etat.zone.organisation)
                secondaire: true
            }
            Texte {
                width: parent.width
                visible: ecran.etat.zone.identite !== ""
                text: Textes.identite(ecran.etat.zone.identite)
                secondaire: true
                wrapMode: Text.WrapAtWordBoundaryOrAnywhere
            }
            Texte {
                width: parent.width
                visible: ecran.etat.connexion.passerelle !== ""
                text: Textes.passerelle(ecran.etat.connexion.passerelle)
                secondaire: true
                wrapMode: Text.WrapAtWordBoundaryOrAnywhere
            }
        }
    }
    Repeater {
        model: ecran.etat.alertes
        delegate: Bandeau {
            required property var modelData
            width: parent.width
            gravite: modelData.niveau
            titre: modelData.niveau === "erreur" ? Textes.alerte : Textes.attention
            message: modelData.texte
        }
    }
    Carte {
        width: parent.width
        visible: ecran.etat.zone.statut === "inscrite"
        contentItem: Column {
            spacing: Theme.e3
            Texte {
                width: parent.width
                text: Textes.agents
                gras: true
                font.pixelSize: Theme.tailleSousTitre
                Accessible.role: Accessible.Heading
            }
            Texte {
                objectName: "etatAgents"
                width: parent.width
                visible: text !== ""
                text: Textes.etatsAgents[ecran.etat.agents.statut] || ""
                secondaire: true
            }
            Repeater {
                model: ecran.etat.agents.statut === "recue" ? ecran.etat.agents.liste : []
                delegate: Column {
                    required property var modelData
                    required property int index
                    objectName: "ligneAgent-" + index
                    width: parent.width
                    Accessible.role: Accessible.StaticText
                    Accessible.name: modelData.adresse + ", " + modelData.presence
                    Texte {
                        width: parent.width
                        text: modelData.adresse
                        wrapMode: Text.WrapAtWordBoundaryOrAnywhere
                        Accessible.ignored: true
                    }
                    Texte {
                        width: parent.width
                        text: modelData.presence
                        secondaire: true
                        font.pixelSize: Theme.taillePetite
                        Accessible.ignored: true
                    }
                }
            }
        }
    }
}
