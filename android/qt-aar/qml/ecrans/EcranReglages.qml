import QtQuick
import AgentBusQt

Item {
    id: ecran

    property var etat
    property bool licencesOuvertes: false
    readonly property bool peutReculer: licencesOuvertes
    signal demande(var action)
    function reculer() { licencesOuvertes = false }

    PageDefilante {
        anchors.fill: parent
        visible: !ecran.licencesOuvertes

        Texte {
            width: parent.width
            text: Textes.reglages
            gras: true
            font.pixelSize: Theme.tailleTitre
            Accessible.role: Accessible.Heading
        }
        LigneReglage {
            objectName: "cleOrdres"
            width: parent.width
            icone: "cadenas"
            titre: Textes.cleOrdres
            description: enabled ? Textes.cleOrdresEtat(ecran.etat.cleOrdres.libelle) : Textes.cleOrdresSansZone
            ouvrable: enabled
            enabled: ecran.etat.zone.statut === "inscrite"
            onClicked: ecran.demande({ action: "ouvrir_cle_ordres" })
        }
        LigneReglage {
            objectName: "licences"
            width: parent.width
            icone: "information"
            titre: Textes.licences
            description: Textes.licencesAide
            ouvrable: true
            onClicked: ecran.licencesOuvertes = true
        }
        LigneReglage {
            objectName: "ancienne"
            width: parent.width
            icone: "reglages"
            titre: Textes.ancienne
            description: Textes.ancienneAide
            ouvrable: true
            onClicked: ecran.demande({ action: "ouvrir_ancienne_interface" })
        }
        LigneReglage {
            width: parent.width
            titre: Textes.version
            description: ecran.etat.application.version
        }
    }
    EcranLicences {
        anchors.fill: parent
        anchors.leftMargin: Theme.e4
        anchors.rightMargin: Theme.e4
        visible: ecran.licencesOuvertes
        onRetour: ecran.reculer()
    }
}
